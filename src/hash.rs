//! Content hashing with BLAKE3 (default) or SHA-256
//!
//! Streaming I/O bounds memory use independently of file size.

use std::fmt;
use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

#[cfg(not(any(feature = "blake3", feature = "sha256")))]
compile_error!("At least one hash algorithm must be enabled");

pub(crate) const HASH_BUFFER_SIZE: usize = 256 * 1024;
#[cfg(feature = "blake3")]
const PARALLEL_CHUNK_SIZE: usize = 1024 * 1024;

pub(crate) fn prepare_buffer(buffer: &mut Vec<u8>, size: u64) {
    #[cfg(feature = "blake3")]
    if size >= 4 * PARALLEL_CHUNK_SIZE as u64
        && buffer.len() < PARALLEL_CHUNK_SIZE
        && rayon::current_num_threads() > 1
    {
        buffer.resize(PARALLEL_CHUNK_SIZE, 0);
    }
    #[cfg(not(feature = "blake3"))]
    let _ = (buffer, size);
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ContentHash {
    #[cfg(feature = "blake3")]
    Blake3([u8; 32]),

    #[cfg(feature = "sha256")]
    Sha256([u8; 32]),
}

impl ContentHash {
    /// Get hash bytes as a slice
    pub fn as_bytes(&self) -> &[u8] {
        match self {
            #[cfg(feature = "blake3")]
            ContentHash::Blake3(bytes) => bytes,
            #[cfg(feature = "sha256")]
            ContentHash::Sha256(bytes) => bytes,
        }
    }

    /// Get hash algorithm name
    pub fn algorithm(&self) -> &'static str {
        match self {
            #[cfg(feature = "blake3")]
            ContentHash::Blake3(_) => "BLAKE3",
            #[cfg(feature = "sha256")]
            ContentHash::Sha256(_) => "SHA-256",
        }
    }
}

impl fmt::Display for ContentHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.as_bytes() {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

/// A hasher that can compute content hashes using streaming I/O
///
/// BLAKE3 is selected whenever its feature is enabled. A SHA-256-only
/// build selects SHA-256.
///
/// ## Example
///
/// ```no_run
/// use janice::hash::Hasher;
/// use std::path::Path;
///
/// # fn main() -> std::io::Result<()> {
/// let mut hasher = Hasher::new();
/// hasher.hash_file(Path::new("file.txt"))?;
/// let hash = hasher.finalize();
/// println!("Hash: {}", hash);
/// # Ok(())
/// # }
/// ```
pub struct Hasher {
    #[cfg(feature = "blake3")]
    inner: blake3::Hasher,
    #[cfg(all(feature = "sha256", not(feature = "blake3")))]
    inner: sha2::Sha256,
}

impl Hasher {
    /// Create a new hasher with the default algorithm.
    pub fn new() -> Self {
        Self { inner: Default::default() }
    }

    /// Update the digest with a slice of bytes.
    pub fn update(&mut self, data: &[u8]) {
        #[cfg(feature = "blake3")]
        self.inner.update(data);
        #[cfg(all(feature = "sha256", not(feature = "blake3")))]
        sha2::Digest::update(&mut self.inner, data);
    }

    pub(crate) fn update_chunk(&mut self, data: &[u8]) {
        #[cfg(feature = "blake3")]
        if data.len() >= PARALLEL_CHUNK_SIZE && rayon::current_num_threads() > 1 {
            self.inner.update_rayon(data);
            return;
        }

        self.update(data);
    }

    /// Hash the contents of a file using a fixed-size read buffer.
    pub fn hash_file(&mut self, path: &Path) -> io::Result<()> {
        let file = File::open(path)?;
        let mut buffer = vec![0u8; HASH_BUFFER_SIZE];
        prepare_buffer(&mut buffer, file.metadata()?.len());
        self.hash_reader(file, &mut buffer)
    }

    pub(crate) fn hash_reader(
        &mut self,
        mut reader: impl Read,
        buffer: &mut [u8],
    ) -> io::Result<()> {
        loop {
            let bytes_read = match reader.read(buffer) {
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                result => result?,
            };
            if bytes_read == 0 {
                return Ok(());
            }
            self.update_chunk(&buffer[..bytes_read]);
        }
    }

    #[cfg(all(unix, feature = "blake3"))]
    pub(crate) fn snapshot(&self) -> Self {
        Self { inner: self.inner.clone() }
    }

    #[cfg(all(unix, feature = "blake3"))]
    pub(crate) fn prefix_hash(&self) -> ContentHash {
        ContentHash::Blake3(*self.inner.finalize().as_bytes())
    }

    /// Finalize the hash and return the result
    ///
    /// This consumes the hasher and returns the computed hash.
    pub fn finalize(self) -> ContentHash {
        #[cfg(feature = "blake3")]
        {
            ContentHash::Blake3(*self.inner.finalize().as_bytes())
        }
        #[cfg(all(feature = "sha256", not(feature = "blake3")))]
        {
            use sha2::Digest;

            ContentHash::Sha256(self.inner.finalize().into())
        }
    }
}

impl Default for Hasher {
    fn default() -> Self {
        Self::new()
    }
}

/// Hash a file and return the content hash
///
/// Convenience function that creates a hasher, hashes the file, and returns the result.
///
/// # Example
///
/// ```no_run
/// use janice::hash::hash_file;
/// use std::path::Path;
///
/// # fn main() -> std::io::Result<()> {
/// let hash = hash_file(Path::new("file.txt"))?;
/// println!("File hash: {}", hash);
/// # Ok(())
/// # }
/// ```
pub fn hash_file(path: &Path) -> io::Result<ContentHash> {
    let mut hasher = Hasher::new();
    hasher.hash_file(path)?;
    Ok(hasher.finalize())
}

/// Hash bytes and return the content hash
///
/// Convenience function for hashing in-memory data.
pub fn hash_bytes(data: &[u8]) -> ContentHash {
    let mut hasher = Hasher::new();
    hasher.update(data);
    hasher.finalize()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::NamedTempFile;

    #[test]
    fn test_hash_empty() {
        let hash = hash_bytes(b"");
        assert!(!hash.as_bytes().is_empty());
    }

    #[test]
    fn test_hash_consistency() {
        let data = b"Hello, Janice!";
        let hash1 = hash_bytes(data);
        let hash2 = hash_bytes(data);
        assert_eq!(hash1, hash2);
    }

    #[test]
    fn test_hash_different_data() {
        let hash1 = hash_bytes(b"foo");
        let hash2 = hash_bytes(b"bar");
        assert_ne!(hash1, hash2);
    }

    #[test]
    fn test_hash_file_streaming() -> io::Result<()> {
        // Create a temporary file
        let mut temp_file = NamedTempFile::new()?;
        let data = b"This is test data for streaming hash";
        temp_file.write_all(data)?;
        temp_file.flush()?;

        // Hash the file
        let file_hash = hash_file(temp_file.path())?;

        // Hash the same data in memory
        let memory_hash = hash_bytes(data);

        // Should produce the same hash
        assert_eq!(file_hash, memory_hash);

        Ok(())
    }

    #[test]
    fn test_hash_display() {
        let hash = hash_bytes(b"test");
        let hash_str = format!("{}", hash);
        assert_eq!(hash_str.len(), 64); // 32 bytes = 64 hex chars
        assert!(hash_str.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn test_incremental_hashing() {
        let mut hasher1 = Hasher::new();
        hasher1.update(b"Hello, ");
        hasher1.update(b"World!");
        let hash1 = hasher1.finalize();

        let hash2 = hash_bytes(b"Hello, World!");

        assert_eq!(hash1, hash2);
    }

    #[test]
    fn test_large_file_streaming() -> io::Result<()> {
        // Create a large temporary file (larger than buffer size)
        let mut temp_file = NamedTempFile::new()?;
        let chunk = vec![0x42u8; HASH_BUFFER_SIZE];

        // Write multiple chunks
        for _ in 0..10 {
            temp_file.write_all(&chunk)?;
        }
        temp_file.flush()?;

        // Hash should complete without error
        let hash = hash_file(temp_file.path())?;
        assert!(!hash.as_bytes().is_empty());

        Ok(())
    }

    #[test]
    fn test_algorithm_name() {
        let hash = hash_bytes(b"test");
        let algo = hash.algorithm();
        assert!(algo == "BLAKE3" || algo == "SHA-256");
    }
}
