
use super::*;

#[test]
fn defaults_read_program_config_for_shape_fields() {
    let request = Request::from_value(&json!({})).unwrap();
    let defaults = ProgramConfig::default();
    assert_eq!(request.n_mm, defaults.n_mm);
    assert_eq!(request.n_parties, defaults.n_parties);
    assert_eq!(request.rfs_steps, defaults.rfs_steps);
    assert_eq!(request.argmin_arity, defaults.argmin_arity);
    assert_eq!(request.n_assets, defaults.n_assets);
    assert_eq!(request.n_requests, defaults.n_requests);
    assert!(request.input_check);
    assert!(request
        .shape()
        .as_array()
        .is_some_and(|pairs| pairs.iter().any(|pair| {
            pair.as_array().is_some_and(|pair| {
                pair.first() == Some(&json!("input_check")) && pair.get(1) == Some(&json!(true))
            })
        })));
}

#[test]
fn resident_service_refuses_unchecked_inputs() {
    let error = Request::from_value(&json!({"input_check": false})).unwrap_err();
    assert!(error.contains("refuses unchecked MPC inputs"), "{error}");
}

#[test]
fn shape_excludes_input_only_fields() {
    let a = Request::from_value(&json!({"user_qty": 100, "seed": 7})).unwrap();
    let b = Request::from_value(&json!({"user_qty": 999, "seed": 9})).unwrap();
    assert_eq!(a.shape(), b.shape());
}

/// The file `--approve-into` writes has to be the file `--approved` reads.
///
/// Shapes are arrays of `(name, value)` pairs. The loader keeps them as a
/// `Value` and compares by equality rather than turning nested arrays into
/// hash keys, so an approved file always loads back into the same shape.
#[test]
fn an_approved_file_loads_back_the_shape_it_was_written_from() {
    let request =
        Request::from_value(&json!({"n_mm": 1, "n_parties": 3, "threshold": 1})).expect("request");
    let shape = request.shape();
    assert!(
        shape.as_array().is_some_and(|pairs| pairs
            .iter()
            .all(|pair| pair.as_array().is_some_and(|pair| pair.len() == 2))),
        "the on-disk shape is an array of pairs: {shape}"
    );

    let dir = std::env::temp_dir().join(format!("qomm-approval-round-trip-{}", std::process::id()));
    let path = dir.join("approved.json");
    let entries = vec![json!({
        "name": "shape0",
        "program_digest": "deadbeef",
        "shape": shape.clone(),
    })];
    write_approvals(&path, &entries).expect("write");
    let loaded = load_approvals(&path).expect("load");
    let _ = fs::remove_dir_all(&dir);

    assert_eq!(loaded.len(), 1);
    assert_eq!(loaded[0].shape, shape);
    assert_eq!(loaded[0].name, "shape0");
    assert_eq!(loaded[0].program_digest, "deadbeef");
}
