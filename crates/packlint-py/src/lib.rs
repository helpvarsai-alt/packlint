//! Thin PyO3 bindings for packlint.
//!
//! Exposes `inspect(path, rules=None)` and `repack(src, dst, plan=None)`.
//! Both return JSON strings, using the same shapes as the CLI `--format json`
//! report and the repair change manifest.

use std::path::Path;

use packlint_core::{
    inspect_archive, load_rules, repair, resolve_rules, CompiledRuleSet, RepairOptions,
    PRESET_NAMES,
};
use pyo3::exceptions::{PyRuntimeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::PyDict;

fn value_error(err: anyhow::Error) -> PyErr {
    PyValueError::new_err(format!("{err:#}"))
}

fn runtime_error(err: anyhow::Error) -> PyErr {
    PyRuntimeError::new_err(format!("{err:#}"))
}

/// `rules` is `None` (generic preset), a preset name, or a path to a rules file.
fn resolve_rule_set(rules: Option<&str>) -> PyResult<CompiledRuleSet> {
    match rules {
        None => {
            let resolved = resolve_rules(None, None).map_err(value_error)?;
            CompiledRuleSet::compile(resolved).map_err(value_error)
        }
        Some(spec) => {
            let path = Path::new(spec);
            if path.is_file() {
                load_rules(Some(path), None).map_err(value_error)
            } else if PRESET_NAMES.contains(&spec) {
                load_rules(None, Some(spec)).map_err(value_error)
            } else {
                Err(PyValueError::new_err(format!(
                    "rules `{spec}` is not a rules file or a preset name ({})",
                    PRESET_NAMES.join(", ")
                )))
            }
        }
    }
}

/// Inspect a ZIP archive and return the JSON check report as a string.
///
/// `rules` may be `None`, a preset name (`generic`, `addon-pack`, `dataset`),
/// or a path to a TOML/JSON rules file. Rule errors raise `ValueError`;
/// I/O and archive errors raise `RuntimeError`.
#[pyfunction]
#[pyo3(signature = (path, rules=None))]
fn inspect(path: &str, rules: Option<&str>) -> PyResult<String> {
    let rule_set = resolve_rule_set(rules)?;
    let report = inspect_archive(Path::new(path), &rule_set).map_err(runtime_error)?;
    serde_json::to_string_pretty(&report)
        .map_err(|err| PyRuntimeError::new_err(format!("cannot encode report: {err}")))
}

/// Write a repaired copy of `src` to `dst` and return the JSON change manifest.
///
/// `plan` is `None` or a dict with optional boolean keys `strip_junk`,
/// `dedupe`, and `dry_run`. The input archive is never modified. Invalid
/// options raise `ValueError`; I/O and archive errors raise `RuntimeError`.
#[pyfunction]
#[pyo3(signature = (src, dst, plan=None))]
fn repack(src: &str, dst: &str, plan: Option<&Bound<'_, PyDict>>) -> PyResult<String> {
    let mut options = RepairOptions::default();
    if let Some(plan) = plan {
        for key in plan.keys() {
            let key: String = key
                .extract()
                .map_err(|_| PyValueError::new_err("plan keys must be strings"))?;
            if !matches!(key.as_str(), "strip_junk" | "dedupe" | "dry_run") {
                return Err(PyValueError::new_err(format!(
                    "unknown plan option `{key}`; expected strip_junk, dedupe, or dry_run"
                )));
            }
        }
        options.strip_junk = get_bool(plan, "strip_junk")?;
        options.dedupe = get_bool(plan, "dedupe")?;
        options.dry_run = get_bool(plan, "dry_run")?;
    }
    let manifest =
        repair(Path::new(src), Path::new(dst), &options).map_err(runtime_error)?;
    serde_json::to_string_pretty(&manifest)
        .map_err(|err| PyRuntimeError::new_err(format!("cannot encode manifest: {err}")))
}

fn get_bool(plan: &Bound<'_, PyDict>, key: &str) -> PyResult<bool> {
    match plan.get_item(key)? {
        Some(value) => value
            .extract::<bool>()
            .map_err(|_| PyValueError::new_err(format!("plan option `{key}` must be a bool"))),
        None => Ok(false),
    }
}

#[pymodule]
fn packlint(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_function(wrap_pyfunction!(inspect, module)?)?;
    module.add_function(wrap_pyfunction!(repack, module)?)?;
    module.add("__version__", env!("CARGO_PKG_VERSION"))?;
    Ok(())
}
