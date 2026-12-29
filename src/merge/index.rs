//! Digest indexes with exact comparisons on bucket hits.
use super::*;

/// Hash-indexed lookup table mapping [`signed_content_digest`] to indices in a
/// signature slice or group vector, confirming bucket hits with
/// [`same_signed_content`] for exact equality in O(1) amortized time.
pub(super) struct SignedContentIndex {
    buckets: HashMap<[u8; 32], Vec<usize>>,
}

impl SignedContentIndex {
    pub(super) fn with_capacity(cap: usize) -> Self {
        Self {
            buckets: HashMap::with_capacity(cap),
        }
    }

    pub(super) fn from_signatures(sigs: &[Signature]) -> Self {
        let mut index = Self::with_capacity(sigs.len());
        for (idx, sig) in sigs.iter().enumerate() {
            index.insert_digest(signed_content_digest(sig), idx);
        }
        index
    }

    pub(super) fn find_in_slice(
        &self,
        sigs: &[Signature],
        needle: &Signature,
        digest: [u8; 32],
    ) -> Option<usize> {
        self.buckets.get(&digest).and_then(|indices| {
            indices
                .iter()
                .copied()
                .find(|&idx| same_signed_content(&sigs[idx], needle))
        })
    }

    pub(super) fn find_in_groups(
        &self,
        groups: &[(Signature, Vec<Signature>)],
        needle: &Signature,
        digest: [u8; 32],
    ) -> Option<usize> {
        self.buckets.get(&digest).and_then(|indices| {
            indices
                .iter()
                .copied()
                .find(|&idx| same_signed_content(&groups[idx].0, needle))
        })
    }

    pub(super) fn insert_digest(&mut self, digest: [u8; 32], idx: usize) {
        self.buckets.entry(digest).or_default().push(idx);
    }
}

/// Hash-indexed lookup table mapping [`user_attribute_digest`] to indices in a
/// [`SignedUserAttribute`] slice, confirming exact `PartialEq` equality on
/// bucket hits for O(1) amortized attribute grouping and lookup.
pub(super) struct UserAttributeIndex {
    pub(super) buckets: HashMap<[u8; 32], Vec<usize>>,
}

impl UserAttributeIndex {
    pub(super) fn with_capacity(cap: usize) -> Self {
        Self {
            buckets: HashMap::with_capacity(cap),
        }
    }

    pub(super) fn from_attributes(attrs: &[SignedUserAttribute]) -> Self {
        let mut index = Self::with_capacity(attrs.len());
        for (idx, attr) in attrs.iter().enumerate() {
            index.insert_digest(user_attribute_digest(&attr.attr), idx);
        }
        index
    }

    pub(super) fn find_in_slice(
        &self,
        attrs: &[SignedUserAttribute],
        needle: &UserAttribute,
        digest: [u8; 32],
    ) -> Option<usize> {
        self.buckets.get(&digest).and_then(|indices| {
            indices
                .iter()
                .copied()
                .find(|&idx| attrs[idx].attr == *needle)
        })
    }

    pub(super) fn insert_digest(&mut self, digest: [u8; 32], idx: usize) {
        self.buckets.entry(digest).or_default().push(idx);
    }
}

/// Group incoming signatures sharing identical signed content in O(N) time so
/// each distinct signed payload is cryptographically verified at most once.
pub(super) fn group_by_signed_content(
    signatures: Vec<Signature>,
) -> Vec<(Signature, Vec<Signature>)> {
    let mut groups: Vec<(Signature, Vec<Signature>)> = Vec::new();
    let mut index = SignedContentIndex::with_capacity(signatures.len());
    for sig in signatures {
        let digest = signed_content_digest(&sig);
        if let Some(pos) = index.find_in_groups(&groups, &sig, digest) {
            if sig
                .config()
                .is_some_and(|c| !c.unhashed_subpackets.is_empty())
            {
                groups[pos].1.push(sig);
            }
        } else {
            let pos = groups.len();
            groups.push((sig, Vec::new()));
            index.insert_digest(digest, pos);
        }
    }
    groups
}

/// Index for exact `Subpacket` membership checks in O(1) amortized time when
/// `slice.len() > MAX_UNHASHED_SUBPACKETS_PER_SIG`, falling back to direct
/// slice scanning for normal small unhashed lists with zero hashing overhead.
pub(super) enum SubpacketSet<'a> {
    Small(&'a [Subpacket]),
    Indexed {
        slice: &'a [Subpacket],
        buckets: HashMap<[u8; 32], Vec<usize>>,
    },
}

impl<'a> SubpacketSet<'a> {
    pub(super) fn from_slice(slice: &'a [Subpacket]) -> Self {
        if slice.len() <= MAX_UNHASHED_SUBPACKETS_PER_SIG {
            return Self::Small(slice);
        }
        #[cfg(test)]
        SUBPACKET_INDEX_BUILDS.with(|c| c.set(c.get() + 1));
        let mut buckets: HashMap<[u8; 32], Vec<usize>> = HashMap::with_capacity(slice.len());
        for (idx, sp) in slice.iter().enumerate() {
            buckets.entry(subpacket_digest(sp)).or_default().push(idx);
        }
        Self::Indexed { slice, buckets }
    }

    pub(super) fn contains(&self, needle: &Subpacket) -> bool {
        match self {
            Self::Small(slice) => slice.contains(needle),
            Self::Indexed { slice, buckets } => buckets
                .get(&subpacket_digest(needle))
                .is_some_and(|indices| indices.iter().any(|&idx| slice[idx] == *needle)),
        }
    }
}

/// True when `source` carries at least one unhashed subpacket not already
/// present on `target`. Avoids redundant signature classification when an
/// incoming duplicate repeats an already-stored signature unchanged, in
/// O(M + N) time even on oversized untrusted base signatures.
pub(super) fn has_new_unhashed_subpackets(target: &Signature, source: &Signature) -> bool {
    let (Some(c1), Some(c2)) = (target.config(), source.config()) else {
        return false;
    };
    let existing = SubpacketSet::from_slice(&c1.unhashed_subpackets);
    has_new_unhashed_with_index(&existing, c2)
}

pub(super) fn has_new_unhashed_with_index(
    existing: &SubpacketSet<'_>,
    source: &pgp::packet::SignatureConfig,
) -> bool {
    source
        .unhashed_subpackets
        .iter()
        .any(|sp| !existing.contains(sp))
}
