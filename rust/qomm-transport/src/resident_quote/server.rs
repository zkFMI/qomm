use super::*;

/// Serve one JSON request and response per line. Each accepted connection is
/// handled independently; quotes themselves are serialized because MP-SPDZ's
/// `Player-Data` inputs are checkout-global files.
pub fn serve(cache: CircuitCache, host: &str, port: u16) -> QuoteResult<()> {
    let listener = TcpListener::bind((host, port)).map_err(|error| error.to_string())?;
    println!("serving on {host}:{port}");
    std::io::stdout()
        .flush()
        .map_err(|error| error.to_string())?;
    let cache = Arc::new(Mutex::new(cache));
    for stream in listener.incoming() {
        let stream = stream.map_err(|error| error.to_string())?;
        let cache = Arc::clone(&cache);
        thread::spawn(move || {
            let _ = handle_client(stream, &cache);
        });
    }
    Ok(())
}

pub(super) fn handle_client(
    stream: TcpStream,
    cache: &Arc<Mutex<CircuitCache>>,
) -> QuoteResult<()> {
    let reader = BufReader::new(stream.try_clone().map_err(|error| error.to_string())?);
    let mut writer = BufWriter::new(stream);
    for line in reader.lines() {
        let line = line.map_err(|error| error.to_string())?;
        if line.trim().is_empty() {
            continue;
        }
        let reply = match serde_json::from_str::<Value>(line.trim()) {
            Ok(request) => {
                let started = Instant::now();
                match cache
                    .lock()
                    .map_err(|_| "circuit cache lock is poisoned".to_string())?
                    .quote(&request)
                {
                    Ok(result) => {
                        let mut value =
                            serde_json::to_value(result).map_err(|error| error.to_string())?;
                        let object = value
                            .as_object_mut()
                            .ok_or_else(|| "quote response is not an object".to_string())?;
                        let mut reply = Map::new();
                        reply.insert("ok".into(), Value::Bool(true));
                        reply.insert(
                            "service_ms".into(),
                            json!(started.elapsed().as_secs_f64() * 1_000.0),
                        );
                        reply.extend(object.clone());
                        Value::Object(reply)
                    }
                    Err(error) => json!({"ok": false, "error": format!("RuntimeError: {error}")}),
                }
            }
            Err(error) => json!({"ok": false, "error": format!("JSONDecodeError: {error}")}),
        };
        serde_json::to_writer(&mut writer, &reply).map_err(|error| error.to_string())?;
        writer.write_all(b"\n").map_err(|error| error.to_string())?;
        writer.flush().map_err(|error| error.to_string())?;
    }
    Ok(())
}

pub(super) fn start_proxy(run_dir: &Path, delay_ms: f64, proxies: &[Value]) -> QuoteResult<Child> {
    let config = run_dir.join("proxy.json");
    let ready = run_dir.join("proxy-ready.json");
    let _ = fs::remove_file(&ready);
    fs::write(
        &config,
        serde_json::to_vec(&json!({
            "one_way_delay_ms": delay_ms,
            "proxies": proxies,
        }))
        .map_err(|error| error.to_string())?,
    )
    .map_err(|error| error.to_string())?;
    let executable = std::env::var_os("QOMM_WAN_PROXY")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            std::env::current_exe()
                .unwrap_or_else(|_| PathBuf::from("wan_proxy"))
                .with_file_name("wan_proxy")
        });
    if !executable.is_file() {
        return Err(format!(
            "{} is missing; build qomm-transport --bin wan_proxy for delayed runs",
            executable.display()
        ));
    }
    let mut child = Command::new(executable)
        .args([
            "--config",
            config.to_str().ok_or("proxy config path is not UTF-8")?,
        ])
        .args([
            "--ready",
            ready.to_str().ok_or("proxy ready path is not UTF-8")?,
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|error| error.to_string())?;
    let deadline = Instant::now() + Duration::from_secs(20);
    while !ready.exists() && Instant::now() < deadline {
        if child
            .try_wait()
            .map_err(|error| error.to_string())?
            .is_some()
        {
            return Err("wan_proxy exited before becoming ready".into());
        }
        thread::sleep(Duration::from_millis(20));
    }
    if !ready.exists() {
        let _ = child.kill();
        let _ = child.wait();
        return Err("wan_proxy did not become ready".into());
    }
    Ok(child)
}

pub(super) fn wait_all(children: &mut [Child], timeout: Duration) -> QuoteResult<bool> {
    let deadline = Instant::now() + timeout;
    let mut done = vec![false; children.len()];
    let mut ok = true;
    loop {
        let mut remaining = 0;
        for (party, child) in children.iter_mut().enumerate() {
            if done[party] {
                continue;
            }
            match child.try_wait().map_err(|error| error.to_string())? {
                Some(status) => {
                    done[party] = true;
                    ok &= status.success();
                }
                None => remaining += 1,
            }
        }
        if remaining == 0 {
            return Ok(ok);
        }
        if Instant::now() >= deadline {
            for child in children.iter_mut() {
                let _ = child.kill();
                let _ = child.wait();
            }
            return Ok(false);
        }
        thread::sleep(Duration::from_millis(10));
    }
}

pub(super) fn verify(mode: Mode, log: &str, reference: &Value) -> QuoteResult<(bool, String)> {
    let padded = integer(reference, "padded_mm")?;
    let mask = reference.get("mask").and_then(json_i128).unwrap_or(0);
    match mode {
        Mode::Rfq => {
            let Some(masked) = named_integer(log, "QOMM_MASKED_KEY=") else {
                return Ok((false, "no masked quote in log".into()));
            };
            let got = unpack_key(masked - mask, padded);
            let want = (
                integer(reference, "best_cost")?,
                integer(reference, "best_mm")?,
            );
            Ok((
                got == want,
                format!("got=({}, {}) want=({}, {})", got.0, got.1, want.0, want.1),
            ))
        }
        Mode::Rfm => {
            let (Some(ask), Some(bid)) = (
                named_integer(log, "QOMM_MASKED_ASK="),
                named_integer(log, "QOMM_MASKED_BID="),
            ) else {
                return Ok((false, "no two-sided quote in log".into()));
            };
            let got = (
                unpack_key(ask - mask, padded),
                unpack_key(bid - mask, padded),
            );
            let want = (
                (
                    integer(reference, "best_ask")?,
                    integer(reference, "best_ask_mm")?,
                ),
                (
                    -integer(reference, "best_bid")?,
                    integer(reference, "best_bid_mm")?,
                ),
            );
            Ok((
                got == want,
                format!(
                    "got=(({}, {}), ({}, {})) want=(({}, {}), ({}, {}))",
                    got.0 .0,
                    got.0 .1,
                    got.1 .0,
                    got.1 .1,
                    want.0 .0,
                    want.0 .1,
                    want.1 .0,
                    want.1 .1
                ),
            ))
        }
        Mode::Rfs => {
            let mut steps = Vec::new();
            for line in log.lines() {
                if let Some(rest) = line.strip_prefix("QOMM_RFS_STEP_") {
                    if let Some((index, key)) = rest.split_once("_KEY=") {
                        if let (Ok(index), Ok(key)) = (index.parse::<usize>(), key.parse::<i128>())
                        {
                            steps.push((index, key));
                        }
                    }
                }
            }
            steps.sort_by_key(|row| row.0);
            let Some((_, key)) = steps.first() else {
                return Ok((false, "no RFS price series in log".into()));
            };
            let first = unpack_key(*key, padded);
            let want = (
                integer(reference, "best_cost")?,
                integer(reference, "best_mm")?,
            );
            Ok((
                first == want,
                format!(
                    "steps={} first=({}, {}) want=({}, {})",
                    steps.len(),
                    first.0,
                    first.1,
                    want.0,
                    want.1
                ),
            ))
        }
    }
}

pub(super) fn parse_seconds(text: &str) -> Option<f64> {
    text.lines().find_map(|line| {
        let line = line.trim();
        let rest = line.strip_prefix("Time")?.trim_start();
        let rest = rest.strip_prefix('=')?.trim_start();
        rest.split_whitespace().next()?.parse().ok()
    })
}

pub(super) fn parse_data_sent(text: &str) -> Option<(Option<f64>, Option<u64>)> {
    text.lines().find_map(|line| {
        let at = line.find("Data sent")?;
        if line[..at].contains("Global") {
            return None;
        }
        let rest = line[at + "Data sent".len()..].trim_start();
        let rest = rest.strip_prefix('=')?.trim_start();
        let mut fields = rest.split_whitespace();
        let mb = fields.next()?.parse().ok();
        let _mb_word = fields.next()?;
        let _in_word = fields.next()?;
        let rounds = fields
            .next()?
            .trim_start_matches('~')
            .replace(',', "")
            .parse()
            .ok();
        Some((mb, rounds))
    })
}

pub(super) fn named_integer(log: &str, prefix: &str) -> Option<i128> {
    log.lines()
        .find_map(|line| line.strip_prefix(prefix)?.trim().parse().ok())
}

pub(super) fn integer(value: &Value, key: &str) -> QuoteResult<i128> {
    value
        .get(key)
        .and_then(json_i128)
        .ok_or_else(|| format!("reference has no integer {key}"))
}

pub(super) fn json_i128(value: &Value) -> Option<i128> {
    value
        .as_i64()
        .map(i128::from)
        .or_else(|| value.as_u64().map(i128::from))
        .or_else(|| value.as_str().and_then(|text| text.parse().ok()))
}

pub(super) fn unpack_key(key: i128, padded: i128) -> (i128, i128) {
    let index = key.rem_euclid(padded);
    ((key - index) / padded, index)
}

pub(super) fn free_port_block(count: usize, start: u16) -> u16 {
    let mut base = start;
    while (base as usize) < 60_000usize.saturating_sub(count) {
        let listeners = (0..count)
            .map(|offset| TcpListener::bind(("127.0.0.1", base + offset as u16)))
            .collect::<Result<Vec<_>, _>>();
        if listeners.is_ok() {
            return base;
        }
        base = base.saturating_add(200);
    }
    panic!("no free port block after scan");
}

pub(super) fn remove_matching(directory: &Path, prefix: &str, suffix: &str) {
    let Ok(entries) = fs::read_dir(directory) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name.starts_with(prefix) && name.ends_with(suffix) {
            let _ = fs::remove_file(entry.path());
        }
    }
}

pub(super) fn tail(text: &str, count: usize) -> String {
    let chars = text.chars().collect::<Vec<_>>();
    chars[chars.len().saturating_sub(count)..].iter().collect()
}

pub(super) fn string(object: &Map<String, Value>, key: &str, default: &str) -> QuoteResult<String> {
    object.get(key).map_or_else(
        || Ok(default.to_string()),
        |value| {
            value
                .as_str()
                .map(ToString::to_string)
                .ok_or_else(|| format!("{key} must be a string"))
        },
    )
}

pub(super) fn required_string(object: &Map<String, Value>, key: &str) -> QuoteResult<String> {
    object
        .get(key)
        .and_then(Value::as_str)
        .map(ToString::to_string)
        .ok_or_else(|| format!("{key} must be a string"))
}

pub(super) fn usize_field(
    object: &Map<String, Value>,
    key: &str,
    default: usize,
) -> QuoteResult<usize> {
    object.get(key).map_or(Ok(default), |value| {
        value
            .as_u64()
            .and_then(|value| usize::try_from(value).ok())
            .ok_or_else(|| format!("{key} must be a non-negative integer"))
    })
}

pub(super) fn u32_field(object: &Map<String, Value>, key: &str, default: u32) -> QuoteResult<u32> {
    object.get(key).map_or(Ok(default), |value| {
        value
            .as_u64()
            .and_then(|value| u32::try_from(value).ok())
            .ok_or_else(|| format!("{key} must be a non-negative 32-bit integer"))
    })
}

pub(super) fn i128_field(
    object: &Map<String, Value>,
    key: &str,
    default: i128,
) -> QuoteResult<i128> {
    object.get(key).map_or(Ok(default), |value| {
        json_i128(value).ok_or_else(|| format!("{key} must be an integer"))
    })
}

pub(super) fn f64_field(object: &Map<String, Value>, key: &str, default: f64) -> QuoteResult<f64> {
    object.get(key).map_or(Ok(default), |value| {
        value
            .as_f64()
            .filter(|value| value.is_finite())
            .ok_or_else(|| format!("{key} must be a finite number"))
    })
}

pub(super) fn bool_field(
    object: &Map<String, Value>,
    key: &str,
    default: bool,
) -> QuoteResult<bool> {
    object.get(key).map_or(Ok(default), |value| {
        value
            .as_bool()
            .ok_or_else(|| format!("{key} must be a boolean"))
    })
}

pub(super) fn optional_i128_array(value: Option<&Value>) -> QuoteResult<Option<Vec<i128>>> {
    let Some(value) = value.filter(|value| !value.is_null()) else {
        return Ok(None);
    };
    let array = value
        .as_array()
        .ok_or_else(|| "ref_table must be an array or null".to_string())?;
    array
        .iter()
        .map(|value| json_i128(value).ok_or_else(|| "ref_table values must be integers".into()))
        .collect::<QuoteResult<Vec<_>>>()
        .map(Some)
}

pub fn load_approvals(path: &Path) -> QuoteResult<Vec<Approval>> {
    let value: Value = serde_json::from_slice(&fs::read(path).map_err(|error| error.to_string())?)
        .map_err(|error| error.to_string())?;
    value
        .as_array()
        .ok_or_else(|| "approved file must contain a JSON array".to_string())?
        .iter()
        .map(Approval::from_json)
        .collect()
}

pub fn write_approvals(path: &Path, entries: &[Value]) -> QuoteResult<()> {
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        fs::create_dir_all(parent).map_err(|error| error.to_string())?;
    }
    let mut bytes = serde_json::to_vec_pretty(entries).map_err(|error| error.to_string())?;
    bytes.push(b'\n');
    fs::write(path, bytes).map_err(|error| error.to_string())
}
