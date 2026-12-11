//! Customer-neutral Draft-2020-12 JSON Schema validator, per-call inlined-literal
//! truth pinning (`{"const": <value>}`), empirical distribution bounds checker, and
//! clean-room zero-PII bundle guard for SimWorld's opt-in Simulated-API mode.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use anyhow::{Result, bail};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

/// Empirical distribution bounds per JSON Pointer path (e.g. `"/items"`, `"/total_cents"`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DistributionBounds {
    /// Maximum UTF-8 byte length of the serialized response payload.
    #[serde(default)]
    pub max_payload_bytes: Option<usize>,
    /// Minimum UTF-8 byte length of the serialized response payload.
    #[serde(default)]
    pub min_payload_bytes: Option<usize>,
    /// Field-level constraints keyed by JSON Pointer (e.g. `"/status"`, `"/items"`).
    #[serde(default)]
    pub fields: BTreeMap<String, FieldDistributionBound>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FieldDistributionBound {
    #[serde(default)]
    pub min_num: Option<f64>,
    #[serde(default)]
    pub max_num: Option<f64>,
    #[serde(default)]
    pub min_len: Option<usize>,
    #[serde(default)]
    pub max_len: Option<usize>,
    #[serde(default)]
    pub min_items: Option<usize>,
    #[serde(default)]
    pub max_items: Option<usize>,
    #[serde(default)]
    pub allowed_values: Vec<Value>,
    #[serde(default)]
    pub disallow_null: bool,
}

/// Result of the 4-stage fail-closed validation gate on a candidate simulated-API payload.
#[derive(Debug, Clone, Default)]
pub struct ValidationOutcome {
    pub schema_valid: bool,
    pub pinned_truth_ok: bool,
    pub distribution_ok: bool,
    pub errors: Vec<String>,
}

impl ValidationOutcome {
    pub fn all_ok(&self) -> bool {
        self.schema_valid && self.pinned_truth_ok && self.distribution_ok
    }
}

/// Build a per-call strict JSON Schema with every authoritative truth value inlined as
/// `{"const": <value>}` so grammar-constrained decoding (`response_format: json_schema`)
/// makes wrong facts structurally unreachable.
pub fn inline_truth_into_schema(
    base_schema: &Value,
    fact_fields: &BTreeMap<String, Value>,
) -> Value {
    let mut schema = base_schema.clone();
    for (ptr, val) in fact_fields {
        let segs = parse_pointer_segments(ptr);
        if segs.is_empty() {
            continue;
        }
        inline_const_at_segments(&mut schema, &segs, val);
    }
    schema
}

fn inline_const_at_segments(schema: &mut Value, segs: &[String], val: &Value) {
    let Some(obj) = schema.as_object_mut() else {
        return;
    };
    let head = &segs[0];
    let tail = &segs[1..];

    // Numeric segment targets array item schema via `prefixItems` (bounded to idx <= 64 to prevent
    // memory exhaustion on huge indices; synthesizes from `items` and bumps `minItems` to `idx+1`).
    if let Ok(idx) = head.parse::<usize>() {
        if idx > 64 {
            return;
        }
        let item_tmpl = obj
            .get("items")
            .cloned()
            .unwrap_or_else(|| json!({"type": "object", "properties": {}, "required": []}));
        if !obj.contains_key("prefixItems") {
            obj.insert(
                "prefixItems".into(),
                Value::Array(vec![item_tmpl; idx + 1]),
            );
        } else if let Some(prefix) = obj.get_mut("prefixItems").and_then(Value::as_array_mut) {
            while prefix.len() <= idx {
                prefix.push(item_tmpl.clone());
            }
        }
        if let Some(prefix) = obj.get_mut("prefixItems").and_then(Value::as_array_mut)
            && idx < prefix.len()
        {
            if tail.is_empty() {
                prefix[idx] = json!({"const": val});
            } else {
                inline_const_at_segments(&mut prefix[idx], tail, val);
            }
        }
        let min_needed = (idx + 1) as u64;
        let cur_min = obj.get("minItems").and_then(Value::as_u64).unwrap_or(0);
        if cur_min < min_needed {
            obj.insert("minItems".into(), json!(min_needed));
        }
        return;
    }

    // Ensure `properties` exists and contains `head`, and ensure `head` is in `required`.
    let props = obj
        .entry("properties")
        .or_insert_with(|| Value::Object(Map::new()));
    if let Some(props_map) = props.as_object_mut() {
        if tail.is_empty() {
            props_map.insert(head.clone(), json!({"const": val}));
        } else {
            let child = props_map
                .entry(head.clone())
                .or_insert_with(|| json!({"type": "object", "properties": {}, "required": []}));
            inline_const_at_segments(child, tail, val);
        }
    }

    let req = obj
        .entry("required")
        .or_insert_with(|| Value::Array(Vec::new()));
    if let Some(req_arr) = req.as_array_mut()
        && !req_arr.iter().any(|v| v.as_str() == Some(head.as_str()))
    {
        req_arr.push(Value::String(head.clone()));
    }
}

/// Overlay authoritative truth values onto a deterministic fallback template (`D0`) or
/// verified JSON object using JSON Pointer / dotted paths.
pub fn overlay_fact_fields(target: &mut Value, fact_fields: &BTreeMap<String, Value>) {
    for (ptr, val) in fact_fields {
        let segs = parse_pointer_segments(ptr);
        if segs.is_empty() {
            continue;
        }
        set_at_segments(target, &segs, val.clone());
    }
}

fn set_at_segments(node: &mut Value, segs: &[String], val: Value) {
    let head = &segs[0];
    let tail = &segs[1..];
    if let Ok(idx) = head.parse::<usize>() {
        if let Some(arr) = node.as_array_mut() {
            if idx > 64 {
                return;
            }
            while arr.len() <= idx {
                arr.push(Value::Null);
            }
            if tail.is_empty() {
                arr[idx] = val;
            } else {
                if !arr[idx].is_object() && !arr[idx].is_array() {
                    arr[idx] = Value::Object(Map::new());
                }
                set_at_segments(&mut arr[idx], tail, val);
            }
            return;
        }
    }
    if !node.is_object() {
        *node = Value::Object(Map::new());
    }
    if let Some(map) = node.as_object_mut() {
        if tail.is_empty() {
            map.insert(head.clone(), val);
        } else {
            let entry = map
                .entry(head.clone())
                .or_insert_with(|| Value::Object(Map::new()));
            set_at_segments(entry, tail, val);
        }
    }
}

/// Look up a JSON Pointer (`"/a/b/0"`) or dotted path (`"a.b.0"`) inside `doc`.
pub fn get_by_path<'a>(doc: &'a Value, path: &str) -> Option<&'a Value> {
    let segs = parse_pointer_segments(path);
    let mut cur = doc;
    for seg in segs {
        match cur {
            Value::Object(m) => cur = m.get(&seg)?,
            Value::Array(arr) => {
                let idx = seg.parse::<usize>().ok()?;
                cur = arr.get(idx)?;
            }
            _ => return None,
        }
    }
    Some(cur)
}

pub fn parse_pointer_segments(path: &str) -> Vec<String> {
    let trimmed = path.trim();
    if trimmed.is_empty() || trimmed == "/" {
        return Vec::new();
    }
    if let Some(rest) = trimmed.strip_prefix('/') {
        rest.split('/')
            .map(|s| s.replace("~1", "/").replace("~0", "~"))
            .collect()
    } else {
        trimmed.split('.').map(str::to_string).collect()
    }
}

/// Run the independent Draft-2020-12 schema check, pinned-truth equality check, and empirical
/// distribution bounds check on a raw candidate payload BEFORE any fallback/overlay.
pub fn validate_candidate_payload(
    candidate: &Value,
    base_schema: &Value,
    fact_fields: &BTreeMap<String, Value>,
    bounds: Option<&DistributionBounds>,
) -> ValidationOutcome {
    let mut out = ValidationOutcome {
        schema_valid: true,
        pinned_truth_ok: true,
        distribution_ok: true,
        errors: Vec::new(),
    };

    // 1. Strict Draft-2020-12 schema validation.
    let mut schema_errs = Vec::new();
    validate_schema_node(candidate, base_schema, base_schema, "$", &mut schema_errs, 0);
    if !schema_errs.is_empty() {
        out.schema_valid = false;
        out.errors.extend(schema_errs);
    }

    // 2. Pinned-truth byte/JSON equality check (exact match on every authoritative fact).
    for (ptr, expected) in fact_fields {
        match get_by_path(candidate, ptr) {
            Some(actual) if json_values_strict_eq(actual, expected) => {}
            Some(actual) => {
                out.pinned_truth_ok = false;
                out.errors.push(format!(
                    "pinned truth mismatch at `{ptr}`: expected {expected}, got {actual}"
                ));
            }
            None => {
                out.pinned_truth_ok = false;
                out.errors.push(format!(
                    "missing pinned truth path `{ptr}` (expected {expected})"
                ));
            }
        }
    }

    // 3. Empirical distribution bounds gate.
    if let Some(b) = bounds {
        let mut dist_errs = Vec::new();
        validate_distribution_bounds(candidate, b, &mut dist_errs);
        if !dist_errs.is_empty() {
            out.distribution_ok = false;
            out.errors.extend(dist_errs);
        }
    }

    out
}

fn json_values_strict_eq(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Number(na), Value::Number(nb)) => {
            if let (Some(ia), Some(ib)) = (na.as_i64(), nb.as_i64()) {
                ia == ib
            } else if let (Some(ua), Some(ub)) = (na.as_u64(), nb.as_u64()) {
                ua == ub
            } else if let (Some(ia), Some(fb)) = (na.as_i64(), nb.as_f64()) {
                exact_i64_f64_eq(ia, fb)
            } else if let (Some(fa), Some(ib)) = (na.as_f64(), nb.as_i64()) {
                exact_i64_f64_eq(ib, fa)
            } else if let (Some(ua), Some(fb)) = (na.as_u64(), nb.as_f64()) {
                exact_u64_f64_eq(ua, fb)
            } else if let (Some(fa), Some(ub)) = (na.as_f64(), nb.as_u64()) {
                exact_u64_f64_eq(ub, fa)
            } else if let (Some(fa), Some(fb)) = (na.as_f64(), nb.as_f64()) {
                fa.to_bits() == fb.to_bits() || (fa == fb && fa.is_finite() && fb.is_finite())
            } else {
                na == nb
            }
        }
        (Value::Array(aa), Value::Array(ab)) => {
            aa.len() == ab.len()
                && aa
                    .iter()
                    .zip(ab.iter())
                    .all(|(x, y)| json_values_strict_eq(x, y))
        }
        (Value::Object(oa), Value::Object(ob)) => {
            oa.len() == ob.len()
                && oa.iter().all(|(k, va)| {
                    ob.get(k)
                        .is_some_and(|vb| json_values_strict_eq(va, vb))
                })
        }
        _ => a == b,
    }
}

fn exact_i64_f64_eq(i: i64, f: f64) -> bool {
    // IEEE-754 f64 integers in [i64::MIN, 2^63) convert to exact i64 via `f as i64`,
    // so `(f as i64) == i` is exact across the entire i64 domain (e.g. 2^54 matches 2^54.0,
    // while 2^53+1 does NOT match 2^53.0).
    f.is_finite()
        && f.fract() == 0.0
        && f >= (i64::MIN as f64)
        && f < 9_223_372_036_854_775_808.0_f64
        && (f as i64) == i
}

fn exact_u64_f64_eq(u: u64, f: f64) -> bool {
    f.is_finite()
        && f.fract() == 0.0
        && f >= 0.0
        && f < 18_446_744_073_709_551_616.0_f64
        && (f as u64) == u
}

fn resolve_local_ref<'a>(root: &'a Value, ref_str: &str) -> Option<&'a Value> {
    let ptr = ref_str.strip_prefix('#')?;
    if ptr.is_empty() {
        return Some(root);
    }
    get_by_path(root, ptr)
}

fn validate_schema_node(
    val: &Value,
    schema: &Value,
    root: &Value,
    path: &str,
    errs: &mut Vec<String>,
    depth: usize,
) {
    if depth > 48 {
        errs.push(format!("{path}: schema validation max recursion depth exceeded"));
        return;
    }
    match schema {
        Value::Bool(true) => return,
        Value::Bool(false) => {
            errs.push(format!("{path}: value disallowed by false schema"));
            return;
        }
        Value::Object(_) => {}
        _ => return,
    }
    let obj = schema.as_object().unwrap();

    if let Some(ref_str) = obj.get("$ref").and_then(Value::as_str) {
        if let Some(target) = resolve_local_ref(root, ref_str) {
            validate_schema_node(val, target, root, path, errs, depth + 1);
        } else {
            errs.push(format!("{path}: unresolved local $ref `{ref_str}`"));
        }
    }

    if let Some(expected_const) = obj.get("const")
        && !json_values_strict_eq(val, expected_const)
    {
        errs.push(format!(
            "{path}: expected const {expected_const}, got {val}"
        ));
    }

    if let Some(enum_vals) = obj.get("enum").and_then(Value::as_array)
        && !enum_vals.iter().any(|e| json_values_strict_eq(val, e))
    {
        errs.push(format!("{path}: value {val} not in enum"));
    }

    if let Some(ty) = obj.get("type") {
        let ok = match ty {
            Value::String(s) => value_matches_type(val, s),
            Value::Array(arr) => arr
                .iter()
                .filter_map(Value::as_str)
                .any(|s| value_matches_type(val, s)),
            _ => true,
        };
        if !ok {
            errs.push(format!("{path}: type mismatch (expected {ty}, got {val})"));
            return;
        }
    }

    if let Some(all_of) = obj.get("allOf").and_then(Value::as_array) {
        for sub in all_of {
            validate_schema_node(val, sub, root, path, errs, depth + 1);
        }
    }
    if let Some(any_of) = obj.get("anyOf").and_then(Value::as_array) {
        let matched = any_of.iter().any(|sub| {
            let mut sub_errs = Vec::new();
            validate_schema_node(val, sub, root, path, &mut sub_errs, depth + 1);
            sub_errs.is_empty()
        });
        if !matched {
            errs.push(format!("{path}: failed all branches of anyOf"));
        }
    }
    if let Some(one_of) = obj.get("oneOf").and_then(Value::as_array) {
        let count = one_of
            .iter()
            .filter(|sub| {
                let mut sub_errs = Vec::new();
                validate_schema_node(val, sub, root, path, &mut sub_errs, depth + 1);
                sub_errs.is_empty()
            })
            .count();
        if count != 1 {
            errs.push(format!(
                "{path}: expected exactly 1 matching branch in oneOf, got {count}"
            ));
        }
    }

    match val {
        Value::Number(n) => {
            if let Some(f) = n.as_f64() {
                if let Some(min) = obj.get("minimum").and_then(Value::as_f64)
                    && f < min
                {
                    errs.push(format!("{path}: {f} < minimum {min}"));
                }
                if let Some(max) = obj.get("maximum").and_then(Value::as_f64)
                    && f > max
                {
                    errs.push(format!("{path}: {f} > maximum {max}"));
                }
                if let Some(emin) = obj.get("exclusiveMinimum").and_then(Value::as_f64)
                    && f <= emin
                {
                    errs.push(format!("{path}: {f} <= exclusiveMinimum {emin}"));
                }
                if let Some(emax) = obj.get("exclusiveMaximum").and_then(Value::as_f64)
                    && f >= emax
                {
                    errs.push(format!("{path}: {f} >= exclusiveMaximum {emax}"));
                }
            }
        }
        Value::String(s) => {
            let char_len = s.chars().count();
            if let Some(min_l) = obj.get("minLength").and_then(Value::as_u64)
                && (char_len as u64) < min_l
            {
                errs.push(format!("{path}: length {char_len} < minLength {min_l}"));
            }
            if let Some(max_l) = obj.get("maxLength").and_then(Value::as_u64)
                && (char_len as u64) > max_l
            {
                errs.push(format!("{path}: length {char_len} > maxLength {max_l}"));
            }
            if let Some(pat) = obj.get("pattern").and_then(Value::as_str) {
                match Regex::new(pat) {
                    Ok(re) => {
                        if !re.is_match(s) {
                            errs.push(format!("{path}: string did not match pattern `{pat}`"));
                        }
                    }
                    Err(e) => {
                        errs.push(format!("{path}: invalid schema regex `{pat}`: {e}"));
                    }
                }
            }
            if let Some(fmt) = obj.get("format").and_then(Value::as_str)
                && !check_string_format(s, fmt)
            {
                errs.push(format!("{path}: invalid string format `{fmt}`"));
            }
        }
        Value::Array(arr) => {
            if let Some(min_i) = obj.get("minItems").and_then(Value::as_u64)
                && (arr.len() as u64) < min_i
            {
                errs.push(format!("{path}: len {} < minItems {min_i}", arr.len()));
            }
            if let Some(max_i) = obj.get("maxItems").and_then(Value::as_u64)
                && (arr.len() as u64) > max_i
            {
                errs.push(format!("{path}: len {} > maxItems {max_i}", arr.len()));
            }
            let prefix_len = if let Some(prefix) = obj.get("prefixItems").and_then(Value::as_array)
            {
                for (idx, (item, sub)) in arr.iter().zip(prefix.iter()).enumerate() {
                    validate_schema_node(
                        item,
                        sub,
                        root,
                        &format!("{path}[{idx}]"),
                        errs,
                        depth + 1,
                    );
                }
                prefix.len()
            } else {
                0
            };
            if let Some(items_schema) = obj.get("items") {
                for (idx, item) in arr.iter().enumerate().skip(prefix_len) {
                    validate_schema_node(
                        item,
                        items_schema,
                        root,
                        &format!("{path}[{idx}]"),
                        errs,
                        depth + 1,
                    );
                }
            }
        }
        Value::Object(map) => {
            if let Some(req) = obj.get("required").and_then(Value::as_array) {
                for k in req.iter().filter_map(Value::as_str) {
                    if !map.contains_key(k) {
                        errs.push(format!("{path}: missing required key `{k}`"));
                    }
                }
            }
            let props = obj.get("properties").and_then(Value::as_object);
            let addl = obj.get("additionalProperties");
            let uneval = obj.get("unevaluatedProperties");
            let mut evaluated_keys: BTreeSet<String> = BTreeSet::new();
            if uneval.is_some() {
                collect_evaluated_object_keys(schema, root, val, &mut evaluated_keys, 0);
            }
            for (k, v) in map {
                let child_path = format!("{path}.{k}");
                if let Some(sub) = props.and_then(|p| p.get(k)) {
                    validate_schema_node(v, sub, root, &child_path, errs, depth + 1);
                } else if let Some(addl_schema) = addl {
                    match addl_schema {
                        Value::Bool(false) => {
                            errs.push(format!("{child_path}: additional property not allowed"));
                        }
                        Value::Bool(true) => {}
                        _ => {
                            validate_schema_node(v, addl_schema, root, &child_path, errs, depth + 1);
                        }
                    }
                } else if let Some(uneval_schema) = uneval
                    && !evaluated_keys.contains(k)
                {
                    match uneval_schema {
                        Value::Bool(false) => {
                            errs.push(format!("{child_path}: unevaluated property not allowed"));
                        }
                        Value::Bool(true) => {}
                        _ => {
                            validate_schema_node(v, uneval_schema, root, &child_path, errs, depth + 1);
                        }
                    }
                }
            }
        }
        _ => {}
    }
}

fn collect_evaluated_object_keys(
    schema: &Value,
    root: &Value,
    val: &Value,
    out: &mut BTreeSet<String>,
    depth: usize,
) {
    if depth > 32 {
        return;
    }
    let Some(obj) = schema.as_object() else {
        return;
    };
    if let Some(ref_str) = obj.get("$ref").and_then(Value::as_str)
        && let Some(target) = resolve_local_ref(root, ref_str)
    {
        collect_evaluated_object_keys(target, root, val, out, depth + 1);
    }
    if let Some(props) = obj.get("properties").and_then(Value::as_object) {
        for k in props.keys() {
            out.insert(k.clone());
        }
    }
    // If this subschema evaluates remaining properties via `additionalProperties` (true or schema),
    // all keys present on `val` are evaluated by this branch.
    if let Some(addl) = obj.get("additionalProperties")
        && !matches!(addl, Value::Bool(false))
        && let Some(map) = val.as_object()
    {
        for k in map.keys() {
            out.insert(k.clone());
        }
    }
    if let Some(all_of) = obj.get("allOf").and_then(Value::as_array) {
        for sub in all_of {
            collect_evaluated_object_keys(sub, root, val, out, depth + 1);
        }
    }
    for comb in ["anyOf", "oneOf"] {
        if let Some(branches) = obj.get(comb).and_then(Value::as_array) {
            for sub in branches {
                let mut sub_errs = Vec::new();
                validate_schema_node(val, sub, root, "$", &mut sub_errs, depth + 1);
                if sub_errs.is_empty() {
                    collect_evaluated_object_keys(sub, root, val, out, depth + 1);
                }
            }
        }
    }
}

fn value_matches_type(val: &Value, ty: &str) -> bool {
    match ty {
        "null" => val.is_null(),
        "boolean" => val.is_boolean(),
        "integer" => val.as_i64().is_some() || val.as_u64().is_some(),
        "number" => val.is_number(),
        "string" => val.is_string(),
        "array" => val.is_array(),
        "object" => val.is_object(),
        _ => true,
    }
}

static RE_DATE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\d{4}-\d{2}-\d{2}$").expect("valid date regex"));
static RE_UUID: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
        .expect("valid uuid regex")
});
static RE_EMAIL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[^\s@]+@[^\s@]+\.[^\s@]+$").expect("valid email format regex")
});

fn check_string_format(s: &str, fmt: &str) -> bool {
    match fmt {
        "date" => RE_DATE.is_match(s),
        "uuid" => RE_UUID.is_match(s),
        "email" => RE_EMAIL.is_match(s),
        "date-time" => s.len() >= 19 && s.contains('T'),
        _ => true,
    }
}

fn validate_distribution_bounds(
    candidate: &Value,
    bounds: &DistributionBounds,
    errs: &mut Vec<String>,
) {
    let encoded_len = serde_json::to_vec(candidate).map(|b| b.len()).unwrap_or(0);
    if let Some(min_b) = bounds.min_payload_bytes
        && encoded_len < min_b
    {
        errs.push(format!(
            "distribution: payload bytes {encoded_len} < min_payload_bytes {min_b}"
        ));
    }
    if let Some(max_b) = bounds.max_payload_bytes
        && encoded_len > max_b
    {
        errs.push(format!(
            "distribution: payload bytes {encoded_len} > max_payload_bytes {max_b}"
        ));
    }
    for (ptr, fb) in &bounds.fields {
        let Some(v) = get_by_path(candidate, ptr) else {
            continue;
        };
        if fb.disallow_null && v.is_null() {
            errs.push(format!("distribution: `{ptr}` must not be null"));
            continue;
        }
        if !fb.allowed_values.is_empty()
            && !fb
                .allowed_values
                .iter()
                .any(|a| json_values_strict_eq(v, a))
        {
            errs.push(format!(
                "distribution: `{ptr}` value {v} outside allowed_values"
            ));
        }
        if let Some(num) = v.as_f64() {
            if let Some(min) = fb.min_num
                && num < min
            {
                errs.push(format!("distribution: `{ptr}`={num} < min_num {min}"));
            }
            if let Some(max) = fb.max_num
                && num > max
            {
                errs.push(format!("distribution: `{ptr}`={num} > max_num {max}"));
            }
        }
        if let Some(s) = v.as_str() {
            let l = s.chars().count();
            if let Some(min_l) = fb.min_len
                && l < min_l
            {
                errs.push(format!("distribution: `{ptr}` len {l} < min_len {min_l}"));
            }
            if let Some(max_l) = fb.max_len
                && l > max_l
            {
                errs.push(format!("distribution: `{ptr}` len {l} > max_len {max_l}"));
            }
        }
        if let Some(arr) = v.as_array() {
            if let Some(min_i) = fb.min_items
                && arr.len() < min_i
            {
                errs.push(format!(
                    "distribution: `{ptr}` items {} < min_items {min_i}",
                    arr.len()
                ));
            }
            if let Some(max_i) = fb.max_items
                && arr.len() > max_i
            {
                errs.push(format!(
                    "distribution: `{ptr}` items {} > max_items {max_i}",
                    arr.len()
                ));
            }
        }
    }
}

/// Clean-room zero-PII guard: detects unmasked real emails (outside RFC 2606 `.invalid` /
/// `.example` / `example.com` / `example.org` / `example.net` synthetic domains) and
/// formatted 11-digit national tax IDs (outside obviously synthetic all-zero / sequential
/// prefixes) inside a simulated-API bundle before allowing remote/synthetic serving.
static RE_RAW_EMAIL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b[A-Z0-9._%+-]+@([A-Z0-9.-]+\.[A-Z]{2,})\b").expect("valid email regex")
});
static RE_FORMATTED_TAX_ID: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b\d{3}\.\d{3}\.\d{3}-\d{2}\b").expect("valid tax id regex"));

pub fn scan_value_for_pii(val: &Value) -> Vec<String> {
    let mut hits = Vec::new();
    scan_value_recursive(val, "$", &mut hits);
    hits
}

/// Streaming JSON string scanner: inspects EVERY decoded JSON string token (including
/// escaped characters inside duplicate or unknown object members that `serde_json::Value`
/// would overwrite) and fails closed on any non-synthetic email or formatted 11-digit tax ID.
pub fn assert_zero_pii_json_stream(raw_json: &str) -> Result<()> {
    struct PiiScanVisitor<'a>(&'a mut Vec<String>);

    impl<'de, 'a> serde::de::Visitor<'de> for PiiScanVisitor<'a> {
        type Value = ();

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("any JSON value")
        }
        fn visit_bool<E>(self, _: bool) -> std::result::Result<(), E> { Ok(()) }
        fn visit_i64<E>(self, _: i64) -> std::result::Result<(), E> { Ok(()) }
        fn visit_u64<E>(self, _: u64) -> std::result::Result<(), E> { Ok(()) }
        fn visit_f64<E>(self, _: f64) -> std::result::Result<(), E> { Ok(()) }
        fn visit_unit<E>(self) -> std::result::Result<(), E> { Ok(()) }
        fn visit_str<E>(self, v: &str) -> std::result::Result<(), E> {
            scan_string_for_pii(v, "$json_token", self.0);
            Ok(())
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> std::result::Result<(), A::Error> {
            while seq.next_element_seed(PiiSeed(self.0))?.is_some() {}
            Ok(())
        }
        fn visit_map<A: serde::de::MapAccess<'de>>(
            self,
            mut map: A,
        ) -> std::result::Result<(), A::Error> {
            while map.next_key_seed(PiiSeed(self.0))?.is_some() {
                map.next_value_seed(PiiSeed(self.0))?;
            }
            Ok(())
        }
    }

    struct PiiSeed<'a>(&'a mut Vec<String>);

    impl<'de, 'a> serde::de::DeserializeSeed<'de> for PiiSeed<'a> {
        type Value = ();
        fn deserialize<D: serde::de::Deserializer<'de>>(
            self,
            deserializer: D,
        ) -> std::result::Result<(), D::Error> {
            deserializer.deserialize_any(PiiScanVisitor(self.0))
        }
    }

    let mut hits = Vec::new();
    let mut de = serde_json::Deserializer::from_str(raw_json);
    serde::de::DeserializeSeed::deserialize(PiiSeed(&mut hits), &mut de)
        .map_err(|e| anyhow::anyhow!("JSON PII stream scan parse error: {e}"))?;
    if !hits.is_empty() {
        let sample = hits.iter().take(5).cloned().collect::<Vec<_>>().join("; ");
        bail!(
            "simulated-API JSON stream failed zero-PII clean-room guard ({} hit(s): {sample})",
            hits.len()
        );
    }
    Ok(())
}

pub fn scan_raw_text_for_pii(raw: &str) -> Vec<String> {
    let mut hits = Vec::new();
    scan_string_for_pii(raw, "$raw", &mut hits);
    hits
}

pub fn assert_zero_pii_raw_text(raw: &str) -> Result<()> {
    let hits = scan_raw_text_for_pii(raw);
    if !hits.is_empty() {
        let sample = hits.iter().take(5).cloned().collect::<Vec<_>>().join("; ");
        bail!(
            "simulated-API raw bundle failed zero-PII clean-room guard ({} hit(s): {sample})",
            hits.len()
        );
    }
    Ok(())
}

const MAX_PII_DIAGNOSTIC_HITS: usize = 8;

fn ends_with_ascii_ci(s: &str, suffix: &str) -> bool {
    let sb = s.as_bytes();
    let pb = suffix.as_bytes();
    sb.len() >= pb.len() && sb[sb.len() - pb.len()..].eq_ignore_ascii_case(pb)
}

fn scan_string_for_pii(s: &str, path: &str, hits: &mut Vec<String>) {
    if hits.len() >= MAX_PII_DIAGNOSTIC_HITS {
        return;
    }
    for cap in RE_RAW_EMAIL.captures_iter(s) {
        let domain = &cap[1];
        let is_synthetic = ends_with_ascii_ci(domain, ".invalid")
            || ends_with_ascii_ci(domain, ".example")
            || ends_with_ascii_ci(domain, ".test")
            || domain.eq_ignore_ascii_case("example.com")
            || domain.eq_ignore_ascii_case("example.org")
            || domain.eq_ignore_ascii_case("example.net");
        if !is_synthetic {
            hits.push(format!("{path}: non-synthetic email detected"));
            if hits.len() >= MAX_PII_DIAGNOSTIC_HITS {
                return;
            }
        }
    }
    for m in RE_FORMATTED_TAX_ID.find_iter(s) {
        let tok = m.as_str();
        if !tok.starts_with("000.") && !tok.starts_with("111.222.333") {
            hits.push(format!("{path}: formatted 11-digit tax ID detected"));
            if hits.len() >= MAX_PII_DIAGNOSTIC_HITS {
                return;
            }
        }
    }
}

fn scan_value_recursive(val: &Value, path: &str, hits: &mut Vec<String>) {
    match val {
        Value::String(s) => {
            scan_string_for_pii(s, path, hits);
        }
        Value::Array(arr) => {
            for (i, item) in arr.iter().enumerate() {
                scan_value_recursive(item, &format!("{path}[{i}]"), hits);
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                // Never echo raw key text in diagnostics so detected PII is never printed!
                let key_path = format!("{path}.<object_key>");
                scan_string_for_pii(k, &key_path, hits);
                scan_value_recursive(v, &format!("{path}.<field>"), hits);
            }
        }
        _ => {}
    }
}

/// Enforce clean-room zero-PII bundle hygiene (fail closed if any real email or tax ID is found).
pub fn assert_zero_pii_bundle(bundle_json: &Value) -> Result<()> {
    let hits = scan_value_for_pii(bundle_json);
    if !hits.is_empty() {
        let sample = hits.iter().take(5).cloned().collect::<Vec<_>>().join("; ");
        bail!(
            "simulated-API bundle failed zero-PII clean-room guard ({} hit(s): {sample})",
            hits.len()
        );
    }
    Ok(())
}

/// Compute verbatim 3-word shingle copy rate in `[0.0, 1.0]` between a generated JSON response
/// and a set of reference example payloads (anti-circularity metric).
pub fn compute_verbatim_copy_rate(candidate: &Value, examples: &[&Value]) -> f64 {
    if examples.is_empty() {
        return 0.0;
    }
    let cand_shingles = extract_shingles(candidate);
    if cand_shingles.is_empty() {
        return 0.0;
    }
    let mut best = 0.0f64;
    for ex in examples {
        let ex_shingles = extract_shingles(ex);
        if ex_shingles.is_empty() {
            continue;
        }
        let overlap = cand_shingles.intersection(&ex_shingles).count();
        let rate = (overlap as f64) / (cand_shingles.len() as f64);
        if rate > best {
            best = rate;
        }
    }
    best
}

fn extract_shingles(val: &Value) -> BTreeSet<(String, String, String)> {
    let text = serde_json::to_string(val).unwrap_or_default();
    let toks: Vec<String> = text
        .split(|c: char| !c.is_alphanumeric())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase())
        .collect();
    let mut set = BTreeSet::new();
    for w in toks.windows(3) {
        set.insert((w[0].clone(), w[1].clone(), w[2].clone()));
    }
    set
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn json_stream_pii_scan_catches_escaped_duplicate_keys_and_numeric_bounds() {
        let dup_escaped = r#"{"contact":"lead\u0040realcorp.com","contact":"ok"}"#;
        assert!(
            assert_zero_pii_json_stream(dup_escaped).is_err(),
            "escaped PII in overwritten duplicate JSON key must fail closed"
        );
        let clean = r#"{"contact":"lead\u0040simworld.invalid","id":"000.111.222-33"}"#;
        assert!(assert_zero_pii_json_stream(clean).is_ok());

        let mut target = json!({"items": []});
        let big_segs = vec!["items".to_string(), "65".to_string(), "id".to_string()];
        set_at_segments(&mut target, &big_segs, json!(1));
        assert!(
            target["items"].as_array().map(|a| a.is_empty()).unwrap_or(false),
            "array index > 64 must not allocate a large array"
        );
        let ok_segs = vec!["items".to_string(), "2".to_string(), "id".to_string()];
        set_at_segments(&mut target, &ok_segs, json!(1));
        assert_eq!(target["items"][2]["id"], json!(1));
        // Object properties named "65" are NOT arrays and MUST still overlay cleanly!
        let mut obj_target = json!({"buckets": {}});
        let obj_segs = vec!["buckets".to_string(), "65".to_string()];
        set_at_segments(&mut obj_target, &obj_segs, json!("ok"));
        assert_eq!(obj_target["buckets"]["65"], json!("ok"));

        // Exact power-of-two above 2^53 (2^54) matches its exact f64, while 2^53+1 must not match 2^53.0.
        assert!(json_values_strict_eq(
            &json!(18_014_398_509_481_984i64),
            &json!(18_014_398_509_481_984.0f64)
        ));
        assert!(!json_values_strict_eq(
            &json!(9_007_199_254_740_993i64),
            &json!(9_007_199_254_740_992.0f64)
        ));
    }
}
