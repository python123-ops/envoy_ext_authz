///|
/// Configuration errors identify which PEM input to replace without exposing
/// certificate or key material.
#derive(Debug)
pub(all) suberror MutualTlsError {
  InvalidServerChain
  InvalidPrivateKey
  InvalidClientCa
  InvalidServerCredentials
}

///|
fn permits_purpose(cert : @x509.Cert, purpose : String) -> Bool {
  guard cert.exts.unknown_critical.is_empty() else { return false }
  match cert.exts.eku {
    None => true
    Some(usages) => usages.contains(purpose) || usages.contains(@x509.eku_any)
  }
}

///|
fn is_signing_ca(cert : @x509.Cert) -> Bool {
  cert.exts.ca && !(cert.exts.key_usage is Some(bits) && !bits.get(5))
}

///|
fn server_chain(pem : Bytes) -> Array[Bytes] raise MutualTlsError {
  let chain = @x509.pems(@utf8.decode(pem)) catch {
    _ => raise InvalidServerChain
  }
  guard !chain.is_empty() else { raise InvalidServerChain }
  for index, der in chain {
    let cert = @x509.parse(der[:]) catch { _ => raise InvalidServerChain }
    guard permits_purpose(cert, @x509.eku_server_auth) else {
      raise InvalidServerChain
    }
    if index == 0 {
      if cert.exts.ca || (cert.exts.key_usage is Some(bits) && !bits.get(0)) {
        raise InvalidServerChain
      }
    } else if !is_signing_ca(cert) {
      raise InvalidServerChain
    }
  }
  chain
}

///|
fn client_roots(pem : Bytes) -> @x509.Roots raise MutualTlsError {
  let roots = @x509.Roots::pem(@utf8.decode(pem)) catch {
    _ => raise InvalidClientCa
  }
  guard roots.length() > 0 else { raise InvalidClientCa }
  for cert in roots.iter() {
    if !is_signing_ca(cert) || !permits_purpose(cert, @x509.eku_client_auth) {
      raise InvalidClientCa
    }
  }
  roots
}

///|
/// Configure a TLS 1.3 gRPC listener that accepts clients signed by the given
/// CA bundle. Supply the server leaf followed by its intermediate certificates,
/// its matching unencrypted PEM key, and at least one client CA certificate.
/// Each connection requires a full client-certificate handshake and offers h2.
/// Pass the configuration to bind(tls=...) or directly to serve(tls=...).
pub fn mutual_tls(
  cert_chain_pem : Bytes,
  private_key_pem : Bytes,
  client_ca_pem : Bytes,
) -> @tls.Server raise MutualTlsError {
  let chain = server_chain(cert_chain_pem)
  let key = @x509.PrivateKey::pem(@utf8.decode(private_key_pem)) catch {
    _ => raise InvalidPrivateKey
  }
  let roots = client_roots(client_ca_pem)
  @tls.Server::new(
    chain,
    key,
    alpn=["h2"],
    versions=[Tls13],
    client_auth=@tls.ClientAuth::new(
      mode=Required,
      roots~,
      policy=@tls.client_policy,
    ),
    tickets=@tls.Tickets::new([], count=0),
    early_limit=0,
  ) catch {
    _ => raise InvalidServerCredentials
  }
}
