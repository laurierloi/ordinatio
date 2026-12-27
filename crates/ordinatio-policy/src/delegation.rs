//! Nested delegation: every step can only narrow what the run may do (FR-08, T2-06).

use crate::capability::agent_may_hold;
use ordinatio_core::{CallerContext, PrincipalKind, Timestamp};

pub const DEFAULT_MAX_DELEGATION_DEPTH: usize = 2;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DelegationError {
    Empty,
    TooDeep {
        depth: usize,
        max: usize,
    },
    /// The same principal appears twice.
    Loop {
        principal: String,
    },
    Expired {
        principal: String,
    },
}

/// Builds the effective context for `chain`, ordered from the acting principal to
/// the root. Each entry holds that principal's own grants.
pub fn delegate(chain: &[CallerContext], max_depth: usize, now: Timestamp) -> Result<CallerContext, DelegationError> {
    let Some(first) = chain.first() else {
        return Err(DelegationError::Empty);
    };
    let depth = chain.len() - 1;
    if depth > max_depth {
        return Err(DelegationError::TooDeep { depth, max: max_depth });
    }
    let mut out = first.clone();
    for (i, c) in chain.iter().enumerate() {
        if chain[..i].iter().any(|p| p.principal_id == c.principal_id) {
            return Err(DelegationError::Loop { principal: c.principal_id.clone() });
        }
        if c.expires_at.is_some_and(|t| t <= now) {
            return Err(DelegationError::Expired { principal: c.principal_id.clone() });
        }
        if c.kind == PrincipalKind::Agent {
            out.capabilities.retain(|&x| agent_may_hold(x));
        }
        out.capabilities = &out.capabilities & &c.capabilities;
        out.domains = out.domains.intersect(&c.domains);
        out.projects = out.projects.intersect(&c.projects);
        out.groups = &out.groups & &c.groups;
        // A higher floor admits fewer documents, so the maximum is the narrowest.
        out.model_policy_floor = out.model_policy_floor.max(c.model_policy_floor);
        out.is_dreaming |= c.is_dreaming;
        out.expires_at = match (out.expires_at, c.expires_at) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
    }
    out.act_chain = chain[1..].iter().map(|c| c.principal_id.clone()).collect();
    Ok(out)
}
