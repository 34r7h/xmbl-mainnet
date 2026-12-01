//! Shard placement choice — port of `PlacementService.choose` in `packages/storage-compute/src/placement.js`.

/// A peer that can take a shard: its id, free capacity in bytes and failure domain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    pub peer: String,
    pub free: u64,
    pub domain: String,
}

/// Choose `n` distinct peers: one per failure domain first (largest free capacity first, ties in input
/// order), then fill from the remaining capacity when there are fewer domains than shards. Domains in
/// `used_domains` (already holding a shard of this object) are skipped in the first pass. Errors with the
/// JS message when fewer than `n` peers qualify.
pub fn choose<'a>(cands: &'a [Candidate], n: usize, used_domains: &[&str]) -> Result<Vec<&'a Candidate>, String> {
    let mut by_free: Vec<(usize, &Candidate)> = cands.iter().enumerate().collect();
    by_free.sort_by(|a, b| b.1.free.cmp(&a.1.free)); // stable, like Array.prototype.sort
    let mut picked: Vec<usize> = Vec::new();
    let mut domains: Vec<&str> = used_domains.to_vec();
    for &(i, c) in &by_free {
        if picked.len() < n && !domains.contains(&c.domain.as_str()) {
            picked.push(i);
            domains.push(&c.domain);
        }
    }
    for &(i, _) in &by_free {
        if picked.len() < n && !picked.contains(&i) {
            picked.push(i);
        }
    }
    if picked.len() < n {
        return Err(format!("placement needs {n} distinct peers with room; only {} qualify", picked.len()));
    }
    Ok(picked.into_iter().map(|i| &cands[i]).collect())
}
