//! Shard placement choice — port of `PlacementService.choose` in `packages/storage-compute/src/placement.js`,
//! including preferred peers (a rank: lower wins, `None` = not preferred) and the spares a failed put moves to.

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
pub fn choose<'a>(
    cands: &'a [Candidate],
    n: usize,
    used_domains: &[&str],
) -> Result<Vec<&'a Candidate>, String> {
    choose_preferring(cands, n, used_domains, |_| None).map(|c| c.picked)
}

/// What [`choose_preferring`] returns: the peers picked, in order, and every other candidate, best first (the
/// spares a shard moves to when its put fails).
#[derive(Debug, Clone, PartialEq)]
pub struct Choice<'a> {
    pub picked: Vec<&'a Candidate>,
    pub spares: Vec<&'a Candidate>,
}

/// The rank of an ordered preference list, as `setPrefer([...])` gives it: the peer's index, or `None`.
pub fn prefer_list<'a>(order: &'a [&'a str]) -> impl Fn(&Candidate) -> Option<f64> + 'a {
    move |c| order.iter().position(|p| *p == c.peer).map(|i| i as f64)
}

/// [`choose`] with preferred peers first: candidates with a rank are taken before the domain spread, lowest rank
/// first (ties by free capacity, then input order), whatever their domain. A non-finite rank is no rank.
pub fn choose_preferring<'a>(
    cands: &'a [Candidate],
    n: usize,
    used_domains: &[&str],
    rank: impl Fn(&Candidate) -> Option<f64>,
) -> Result<Choice<'a>, String> {
    let mut by_free: Vec<(usize, &Candidate)> = cands.iter().enumerate().collect();
    by_free.sort_by_key(|c| std::cmp::Reverse(c.1.free)); // stable, like Array.prototype.sort
    let mut preferred: Vec<(usize, f64)> = by_free
        .iter()
        .filter_map(|&(i, c)| rank(c).filter(|r| r.is_finite()).map(|r| (i, r)))
        .collect();
    preferred.sort_by(|a, b| a.1.total_cmp(&b.1));
    let mut picked: Vec<usize> = Vec::new();
    let mut domains: Vec<&str> = used_domains.to_vec();
    for &(i, _) in &preferred {
        if picked.len() < n {
            picked.push(i);
            domains.push(&cands[i].domain);
        }
    }
    for &(i, c) in &by_free {
        if picked.len() < n && !picked.contains(&i) && !domains.contains(&c.domain.as_str()) {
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
        return Err(format!(
            "placement needs {n} distinct peers with room; only {} qualify",
            picked.len()
        ));
    }
    let spares = by_free
        .iter()
        .filter(|(i, _)| !picked.contains(i))
        .map(|&(_, c)| c)
        .collect();
    Ok(Choice {
        picked: picked.into_iter().map(|i| &cands[i]).collect(),
        spares,
    })
}
