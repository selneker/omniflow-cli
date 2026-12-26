use prsocial_contracts::Runtime;

/// Composition-root seam for the execution Runtime.
///
/// `crates/runtime` is owned by the Runtime team and is intentionally not part
/// of the Core Engine branch. When that crate is present, this function should
/// return its concrete `Runtime` implementation; every other CLI command works
/// without a runtime, and `prsocial run --due` fails closed with a clear message
/// while none is linked.
pub fn production_runtime() -> Option<Box<dyn Runtime>> {
    None
}
