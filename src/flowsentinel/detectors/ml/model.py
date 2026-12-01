from __future__ import annotations

import hashlib
import hmac
import json
import pickle
from collections.abc import Sequence
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from flowsentinel.features.schema import FEATURE_SCHEMA_VERSION, FLOW_FEATURE_NAMES


class ModelSecurityError(Exception):
    """Raised when model integrity or security constraints are violated (FR-ML-07, NFR-SEC-02)."""


class ModelSchemaError(Exception):
    """Raised when a model artifact violates feature schema version compatibility (FR-ML-06)."""


@dataclass(slots=True)
class ModelMetadata:
    """Model sidecar metadata specification matching SRS Section 7.5."""

    model_id: str
    algorithm: str
    created_utc: str = field(
        default_factory=lambda: datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    )
    seed: int = 42
    feature_schema_version: int = FEATURE_SCHEMA_VERSION
    training_data_sha256: str = ""
    library_versions: dict[str, str] = field(default_factory=dict)
    imbalance_method: str = "none"
    threshold: float = 0.80
    metrics: dict[str, float] = field(default_factory=dict)
    model_sha256: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Convert metadata to dictionary representation."""
        return asdict(self)

    def to_json(self, indent: int = 2) -> str:
        """Serialize metadata to formatted JSON string."""
        return json.dumps(self.to_dict(), indent=indent, sort_keys=True)

    def save(self, path: str | Path) -> None:
        """Write metadata to JSON sidecar file."""
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(self.to_json(), encoding="utf-8")

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ModelMetadata:
        """Instantiate ModelMetadata from dictionary."""
        return cls(
            model_id=str(data.get("model_id", "unknown")),
            algorithm=str(data.get("algorithm", "unknown")),
            created_utc=str(data.get("created_utc", "")),
            seed=int(data.get("seed", 42)),
            feature_schema_version=int(data.get("feature_schema_version", FEATURE_SCHEMA_VERSION)),
            training_data_sha256=str(data.get("training_data_sha256", "")),
            library_versions=dict(data.get("library_versions", {})),
            imbalance_method=str(data.get("imbalance_method", "none")),
            threshold=float(data.get("threshold", 0.80)),
            metrics=dict(data.get("metrics", {})),
            model_sha256=str(data.get("model_sha256", "")),
        )

    @classmethod
    def load(cls, path: str | Path) -> ModelMetadata:
        """Load and parse ModelMetadata from JSON sidecar file."""
        file_path = Path(path)
        if not file_path.is_file():
            raise FileNotFoundError(f"Model metadata sidecar not found: {file_path}")
        content = json.loads(file_path.read_text(encoding="utf-8"))
        return cls.from_dict(content)


def compute_file_sha256(file_path: str | Path, chunk_size: int = 65536) -> str:
    """Compute SHA-256 digest of a local file in bounded chunks."""
    target = Path(file_path)
    if not target.is_file():
        raise FileNotFoundError(f"File not found for hash calculation: {target}")

    hasher = hashlib.sha256()
    with target.open("rb") as f:
        while chunk := f.read(chunk_size):
            hasher.update(chunk)
    return hasher.hexdigest().lower()


def verify_model_integrity(model_path: str | Path, expected_sha256: str) -> bool:
    """Verify that model file matches expected SHA-256 in constant time (FR-ML-07)."""
    if not expected_sha256:
        return False
    computed = compute_file_sha256(model_path)
    return hmac.compare_digest(computed.lower(), expected_sha256.lower())


class SafeModelArtifact:
    """Encapsulates a verified ML model with metadata and zero-payload scoring (FR-ML-10)."""

    def __init__(self, model: Any, metadata: ModelMetadata) -> None:
        self.model = model
        self.metadata = metadata

    def predict_score(self, features: Any) -> float:
        """Score flow using feature vector only, strictly enforcing zero-payload policy (FR-ML-10).

        Args:
            features: FlowFeatures dataclass, dictionary of features, or numeric sequence.

        Returns:
            Normalized anomaly or attack probability score in range [0.0, 1.0].
        """
        # Strict zero-payload enforcement (FR-ML-10, NFR-SEC-05)
        # Reject raw frames, packets, or payload byte objects immediately
        if isinstance(features, (bytes, bytearray, memoryview)):
            raise TypeError(
                "Zero-payload policy violation: ML detector scores flows strictly from numeric "
                "feature vectors, never from payload bytes (FR-ML-10)."
            )
        if hasattr(features, "payload_len") and hasattr(features, "tcp_flags"):
            raise TypeError(
                "Zero-payload policy violation: ML detector accepts FlowFeatures, not Packet "
                "objects (FR-ML-10)."
            )

        # Extract numeric vector matching FLOW_FEATURE_NAMES
        vector: list[float]
        if hasattr(features, "to_dict"):
            d = features.to_dict()
            vector = [float(d.get(name, 0.0)) for name in FLOW_FEATURE_NAMES]
        elif isinstance(features, dict):
            vector = [float(features.get(name, 0.0)) for name in FLOW_FEATURE_NAMES]
        elif isinstance(features, Sequence):
            vector = [float(x) for x in features]
        else:
            raise TypeError(
                f"Unsupported feature type '{type(features).__name__}'. Expected FlowFeatures "
                f"or feature mapping (FR-ML-10)."
            )

        # Score with underlying model
        score: float
        if hasattr(self.model, "predict_proba"):
            probs = self.model.predict_proba([vector])
            score = float(probs[0][1]) if len(probs[0]) > 1 else float(probs[0][0])
        elif hasattr(self.model, "score_samples"):
            raw = self.model.score_samples([vector])[0]
            score = max(0.0, min(1.0, float(-raw)))
        elif hasattr(self.model, "decision_function"):
            raw_dec = self.model.decision_function([vector])[0]
            score = max(0.0, min(1.0, float(0.5 - raw_dec)))
        elif callable(self.model):
            res = self.model(vector)
            score = float(res)
        else:
            score = 0.0

        return max(0.0, min(1.0, score))

    def is_anomaly(
        self,
        features: Any,
        threshold: float | None = None,
    ) -> tuple[bool, float]:
        """Evaluate if flow score exceeds target operating threshold (FR-ML-08)."""
        active_thresh = self.metadata.threshold if threshold is None else float(threshold)
        score = self.predict_score(features)
        return (score >= active_thresh, score)


def save_model_artifact(
    model: Any,
    metadata: ModelMetadata,
    model_path: str | Path,
    metadata_path: str | Path | None = None,
) -> SafeModelArtifact:
    """Serialize model artifact and generate SHA-256 sidecar metadata (FR-ML-06)."""
    m_path = Path(model_path)
    m_path.parent.mkdir(parents=True, exist_ok=True)

    try:
        import joblib

        joblib.dump(model, m_path)
    except ImportError:
        with m_path.open("wb") as f:
            pickle.dump(model, f, protocol=pickle.HIGHEST_PROTOCOL)

    sha256_digest = compute_file_sha256(m_path)
    metadata.model_sha256 = sha256_digest

    sidecar_path = Path(metadata_path) if metadata_path else m_path.with_suffix(".json")
    metadata.save(sidecar_path)

    return SafeModelArtifact(model=model, metadata=metadata)


def load_verified_model(
    model_path: str | Path,
    metadata_path: str | Path | None = None,
    trusted_dirs: Sequence[str | Path] | None = None,
) -> SafeModelArtifact:
    """Safely load a model file after SHA-256 verification against sidecar (FR-ML-07, NFR-SEC-02).

    Refuses to deserialize model file if SHA-256 checksum does not match metadata sidecar.
    """
    m_path = Path(model_path).resolve()
    if not m_path.is_file():
        raise FileNotFoundError(f"Model file not found: {m_path}")

    if trusted_dirs is not None:
        resolved_dirs = [Path(d).resolve() for d in trusted_dirs]
        if not any(m_path == d or d in m_path.parents for d in resolved_dirs):
            raise ModelSecurityError(
                f"Model file '{m_path}' is outside designated trusted directories (NFR-SEC-02)."
            )

    sidecar = Path(metadata_path).resolve() if metadata_path else m_path.with_suffix(".json")
    if not sidecar.is_file():
        raise ModelSecurityError(
            f"Missing required metadata sidecar JSON '{sidecar}' for model '{m_path}' (FR-ML-06)."
        )

    metadata = ModelMetadata.load(sidecar)

    if metadata.feature_schema_version != FEATURE_SCHEMA_VERSION:
        raise ModelSchemaError(
            f"Model schema version mismatch: model requires schema version "
            f"{metadata.feature_schema_version}, current system is {FEATURE_SCHEMA_VERSION}."
        )

    if not verify_model_integrity(m_path, metadata.model_sha256):
        actual_hash = compute_file_sha256(m_path)
        raise ModelSecurityError(
            f"SECURITY ALERT: SHA-256 mismatch for model file '{m_path}'! "
            f"Expected {metadata.model_sha256}, calculated {actual_hash}. "
            f"Model loading rejected to prevent arbitrary code execution (FR-ML-07, RK-05)."
        )

    model_obj: Any
    try:
        import joblib

        model_obj = joblib.load(m_path)
    except ImportError:
        with m_path.open("rb") as f:
            model_obj = pickle.load(f)  # noqa: S301

    return SafeModelArtifact(model=model_obj, metadata=metadata)
