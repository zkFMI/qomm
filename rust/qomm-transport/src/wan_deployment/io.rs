use super::*;

pub(super) fn directory_mode(path: &Path) -> Result<(), String> {
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).map_err(|error| error.to_string())
}

pub(super) fn create_directory(path: &Path) -> Result<(), String> {
    fs::create_dir_all(path).map_err(|error| error.to_string())?;
    directory_mode(path)
}

pub(super) fn prepare_new_directory(path: &Path) -> Result<(), String> {
    if path.exists() || fs::symlink_metadata(path).is_ok() {
        return Err(format!("refusing to overwrite {}", path.display()));
    }
    create_directory(path)
}

pub(super) fn write_file(path: &Path, bytes: &[u8], mode: u32) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        create_directory(parent)?;
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|error| error.to_string())?;
    file.write_all(bytes).map_err(|error| error.to_string())?;
    file.sync_all().map_err(|error| error.to_string())?;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
        .map_err(|error| error.to_string())?;
    File::open(path.parent().unwrap_or_else(|| Path::new(".")))
        .and_then(|directory| directory.sync_all())
        .map_err(|error| error.to_string())
}

pub(super) fn write_json<T: Serialize>(path: &Path, value: &T, mode: u32) -> Result<(), String> {
    let mut bytes = serde_json::to_vec_pretty(value).map_err(|error| error.to_string())?;
    bytes.push(b'\n');
    write_file(path, &bytes, mode)
}

pub(super) fn copy_file(source: &Path, target: &Path, mode: u32) -> Result<(), String> {
    let bytes = read_bounded(source, MAX_FILE_BYTES)?;
    write_file(target, &bytes, mode)
}

pub(super) fn read_bounded(path: &Path, maximum: u64) -> Result<Vec<u8>, String> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|error| format!("{} cannot be opened safely: {error}", path.display()))?;
    let metadata = file.metadata().map_err(|error| error.to_string())?;
    if !metadata.is_file() || metadata.len() == 0 || metadata.len() > maximum {
        return Err(format!("{} is not a bounded regular file", path.display()));
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    Read::by_ref(&mut file)
        .take(maximum + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| error.to_string())?;
    if bytes.len() as u64 > maximum {
        return Err(format!("{} exceeds its bound", path.display()));
    }
    Ok(bytes)
}

pub(super) fn read_json<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<T, String> {
    serde_json::from_slice(&read_bounded(path, MAX_FILE_BYTES)?).map_err(|error| error.to_string())
}

pub fn read_deployment_spec(path: &Path) -> Result<WanDeploymentSpec, String> {
    let spec: WanDeploymentSpec = read_json(path)?;
    spec.validate(now()?)?;
    Ok(spec)
}

pub(super) fn digest(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

pub(super) fn digest_file(path: &Path) -> Result<String, String> {
    Ok(digest(&read_bounded(path, MAX_FILE_BYTES)?))
}

pub(super) fn digest_runtime_file(path: &Path, executable: bool) -> Result<String, String> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|error| format!("{} cannot be opened safely: {error}", path.display()))?;
    let metadata = file.metadata().map_err(|error| error.to_string())?;
    if !metadata.is_file()
        || metadata.len() == 0
        || metadata.len() > MAX_RUNTIME_FILE_BYTES
        || (executable && metadata.permissions().mode() & 0o111 == 0)
    {
        return Err(format!(
            "{} is not a bounded{} runtime file",
            path.display(),
            if executable { " executable" } else { "" }
        ));
    }
    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let count = file.read(&mut buffer).map_err(|error| error.to_string())?;
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
    }
    Ok(hex::encode(hasher.finalize()))
}

pub(super) fn read_private_bounded(path: &Path, maximum: u64) -> Result<Vec<u8>, String> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|error| format!("{} cannot be opened safely: {error}", path.display()))?;
    let metadata = file.metadata().map_err(|error| error.to_string())?;
    // SAFETY: geteuid has no preconditions and does not dereference memory.
    let owner = unsafe { libc::geteuid() };
    let mode = metadata.permissions().mode() & 0o777;
    if !metadata.is_file()
        || metadata.len() == 0
        || metadata.len() > maximum
        || metadata.uid() != owner
        || mode != 0o600
    {
        return Err(format!(
            "{} must be a non-empty, owner-held mode-600 regular file",
            path.display()
        ));
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    Read::by_ref(&mut file)
        .take(maximum + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| error.to_string())?;
    if bytes.len() as u64 > maximum {
        bytes.fill(0);
        return Err(format!("{} exceeds its bound", path.display()));
    }
    Ok(bytes)
}

pub(super) fn read_private_secret(path: &Path) -> Result<Vec<u8>, String> {
    let mut bytes = read_private_bounded(path, MAX_FILE_BYTES)?;
    while bytes
        .last()
        .is_some_and(|byte| matches!(byte, b'\n' | b'\r'))
    {
        bytes.pop();
    }
    if bytes.len() < 12 {
        bytes.fill(0);
        return Err(format!("{} contains a short secret", path.display()));
    }
    Ok(bytes)
}

pub(super) fn write_or_verify_file(path: &Path, bytes: &[u8], mode: u32) -> Result<(), String> {
    if path.exists() || fs::symlink_metadata(path).is_ok() {
        if read_bounded(path, (bytes.len() as u64).saturating_add(1))? != bytes {
            return Err(format!(
                "refusing to replace changed file {}",
                path.display()
            ));
        }
        return Ok(());
    }
    let parent = path
        .parent()
        .ok_or_else(|| format!("{} has no parent directory", path.display()))?;
    if !parent.is_dir() {
        return Err(format!("{} parent directory is absent", path.display()));
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|error| error.to_string())?;
    file.write_all(bytes).map_err(|error| error.to_string())?;
    file.sync_all().map_err(|error| error.to_string())?;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
        .map_err(|error| error.to_string())?;
    File::open(parent)
        .and_then(|directory| directory.sync_all())
        .map_err(|error| error.to_string())
}

pub(super) fn random_secret() -> Vec<u8> {
    let mut entropy = [0_u8; 32];
    OsRng.fill_bytes(&mut entropy);
    let encoded = hex::encode(entropy).into_bytes();
    entropy.fill(0);
    encoded
}

pub(super) fn private_key(path: &Path) -> Result<PKey<Private>, String> {
    PKey::private_key_from_pem(&read_bounded(path, MAX_FILE_BYTES)?)
        .map_err(|error| error.to_string())
}

pub(super) fn certificate(path: &Path) -> Result<X509, String> {
    X509::from_pem(&read_bounded(path, MAX_FILE_BYTES)?).map_err(|error| error.to_string())
}

pub(super) fn current_certificate(certificate: &X509, at: u64, name: &str) -> Result<(), String> {
    if !zkfmi_crypto::tls::certificate_uses_pqc_authentication(certificate) {
        return Err(format!(
            "{name} does not use the required ML-DSA-65 authentication"
        ));
    }
    let at = i64::try_from(at).map_err(|_| "certificate time exceeds i64".to_string())?;
    let instant = Asn1Time::from_unix(at).map_err(|error| error.to_string())?;
    if certificate
        .not_before()
        .compare(&instant)
        .map_err(|error| error.to_string())?
        == Ordering::Greater
        || certificate
            .not_after()
            .compare(&instant)
            .map_err(|error| error.to_string())?
            != Ordering::Greater
    {
        return Err(format!("{name} is not valid at the enrollment time"));
    }
    Ok(())
}

pub(super) fn request(path: &Path) -> Result<X509Req, String> {
    X509Req::from_pem(&read_bounded(path, MAX_FILE_BYTES)?).map_err(|error| error.to_string())
}

pub(super) fn encode_registry(registry: &SignedCohortRegistry) -> KybRegistryDocument {
    KybRegistryDocument {
        cohort: registry.cohort.clone(),
        registry_epoch: registry.registry_epoch,
        expires_at: registry.expires_at,
        points: registry
            .points
            .iter()
            .map(|point| hex::encode(point.compress().as_bytes()))
            .collect(),
        issuer: hex::encode(registry.issuer.as_bytes()),
        registry_id: hex::encode(registry.registry_id),
        signature: hex::encode(&registry.signature),
    }
}

pub(super) fn encode_presentation(presentation: &KybPresentation) -> KybPresentationDocument {
    KybPresentationDocument {
        cohort: presentation.cohort.clone(),
        registry_id: hex::encode(presentation.registry_id),
        scope: String::from_utf8_lossy(&presentation.scope).into_owned(),
        context_hash: hex::encode(presentation.context_hash),
        nullifier: hex::encode(presentation.proof.nullifier.compress().as_bytes()),
        challenges: presentation
            .proof
            .challenges
            .iter()
            .map(|scalar| hex::encode(scalar.as_bytes()))
            .collect(),
        responses: presentation
            .proof
            .responses
            .iter()
            .map(|scalar| hex::encode(scalar.as_bytes()))
            .collect(),
    }
}

pub(super) fn fixed_hex<const N: usize>(value: &str, name: &str) -> Result<[u8; N], String> {
    hex::decode(value)
        .map_err(|_| format!("{name} must be {N}-byte hexadecimal"))?
        .try_into()
        .map_err(|_| format!("{name} must be {N}-byte hexadecimal"))
}

pub(super) fn decode_point(value: &str, name: &str) -> Result<RistrettoPoint, String> {
    CompressedRistretto(fixed_hex(value, name)?)
        .decompress()
        .ok_or_else(|| format!("{name} is not a canonical Ristretto point"))
}

pub(super) fn decode_scalar(value: &str, name: &str) -> Result<Scalar, String> {
    Option::<Scalar>::from(Scalar::from_canonical_bytes(fixed_hex(value, name)?))
        .ok_or_else(|| format!("{name} is not a canonical scalar"))
}

pub(super) fn decode_kyb(
    document: &KybDeploymentDocument,
) -> Result<
    (
        SignedCohortRegistry,
        KybPresentation,
        zkpi_proofs::kyb::KybIssuerKey,
    ),
    String,
> {
    let issuer = zkpi_proofs::kyb::KybIssuerKey::from_bytes(
        &hex::decode(&document.trusted_issuer)
            .map_err(|_| "malformed hybrid issuer key".to_string())?,
    )
    .map_err(|_| "KYB issuer is not a canonical Ed25519 key".to_string())?;
    let registry_issuer = zkpi_proofs::kyb::KybIssuerKey::from_bytes(
        &hex::decode(&document.registry.issuer)
            .map_err(|_| "malformed hybrid issuer key".to_string())?,
    )
    .map_err(|_| "registry issuer is not a canonical Ed25519 key".to_string())?;
    let registry = SignedCohortRegistry {
        cohort: document.registry.cohort.clone(),
        registry_epoch: document.registry.registry_epoch,
        expires_at: document.registry.expires_at,
        points: document
            .registry
            .points
            .iter()
            .enumerate()
            .map(|(index, value)| decode_point(value, &format!("registry point {index}")))
            .collect::<Result<Vec<_>, _>>()?,
        issuer: registry_issuer,
        registry_id: fixed_hex(&document.registry.registry_id, "registry id")?,
        signature: hex::decode(&document.registry.signature)
            .map_err(|_| "registry signature must be hexadecimal".to_string())?,
    };
    let presentation = KybPresentation {
        cohort: document.presentation.cohort.clone(),
        registry_id: fixed_hex(
            &document.presentation.registry_id,
            "presentation registry id",
        )?,
        scope: document.presentation.scope.as_bytes().to_vec(),
        context_hash: fixed_hex(&document.presentation.context_hash, "presentation context")?,
        proof: Proof {
            nullifier: decode_point(&document.presentation.nullifier, "presentation nullifier")?,
            challenges: document
                .presentation
                .challenges
                .iter()
                .enumerate()
                .map(|(index, value)| {
                    decode_scalar(value, &format!("presentation challenge {index}"))
                })
                .collect::<Result<Vec<_>, _>>()?,
            responses: document
                .presentation
                .responses
                .iter()
                .enumerate()
                .map(|(index, value)| {
                    decode_scalar(value, &format!("presentation response {index}"))
                })
                .collect::<Result<Vec<_>, _>>()?,
        },
    };
    Ok((registry, presentation, issuer))
}
