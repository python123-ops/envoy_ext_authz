///|
/// A policy revision and its application-defined checkpoint bytes.
pub(all) struct PolicySnapshot {
  revision : UInt64
  payload : Bytes
}

///|
/// Identifies the exact application payload installed at a checkpoint revision.
#derive(Eq, Debug)
pub struct PolicyIdentity {
  revision : UInt64
  payload_sha256 : String
}

///|
/// Reconstruct an identity from a revision and a canonical lowercase SHA-256 digest.
pub fn PolicyIdentity::from_sha256(
  revision : UInt64,
  payload_sha256 : String,
) -> PolicyIdentity? {
  guard payload_sha256.length() == 64 &&
    payload_sha256
    .iter()
    .all(c => (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) else {
    return None
  }
  Some({ revision, payload_sha256, })
}

///|
pub fn PolicySnapshot::identity(self : PolicySnapshot) -> PolicyIdentity {
  let digest = @sha2.hash(self.payload[:], kind=Sha256)
  { revision: self.revision, payload_sha256: @hex.encode(digest[:]), }
}

///|
let checkpoint_magic = b"AUTHZCP\x01"

///|
let checkpoint_header_bytes = 24

///|
let checkpoint_digest_bytes = 32

///|
let checkpoint_max_payload_bytes = 65_536

///|
let checkpoint_max_file_bytes : Int32 = checkpoint_header_bytes +
  checkpoint_max_payload_bytes +
  checkpoint_digest_bytes

///|
// v1 stores the magic, two big-endian UInt64 values (revision and payload
// length), the payload, and SHA-256 of the complete header and payload.
fn encode_checkpoint(
  snapshot : PolicySnapshot,
) -> Bytes raise CheckpointStoreError {
  let size = snapshot.payload.length()
  guard size <= checkpoint_max_payload_bytes else { raise InvalidSnapshotSize }
  let body = checkpoint_magic +
    snapshot.revision.to_be_bytes() +
    size.to_uint64().to_be_bytes() +
    snapshot.payload
  body + @sha2.hash(body[:], kind=Sha256)
}

///|
fn decode_checkpoint(data : Bytes) -> PolicySnapshot raise CheckpointStoreError {
  let size = data.length()
  guard size >= checkpoint_header_bytes + checkpoint_digest_bytes &&
    size <= checkpoint_max_file_bytes else {
    raise InvalidSnapshotSize
  }
  guard data.has_prefix(checkpoint_magic[:]) &&
    data[checkpoint_magic.length():checkpoint_header_bytes]
    is [u64be(revision), u64be(declared)] else {
    raise InvalidSnapshotHeader
  }
  let digest_at = size - checkpoint_digest_bytes
  // Bound the actual buffer first and compare in UInt64 before any narrowing.
  guard declared == (digest_at - checkpoint_header_bytes).to_uint64() else {
    raise InvalidSnapshotSize
  }
  let digest = @sha2.hash(data[:digest_at], kind=Sha256)
  guard digest[:] == data[digest_at:] else { raise InvalidSnapshotDigest }
  { revision, payload: data[checkpoint_header_bytes:digest_at].to_owned(), }
}
