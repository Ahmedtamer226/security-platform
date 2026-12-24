"""Load the trained detector, or train it reproducibly if it is missing or outdated."""

from __future__ import annotations

from pathlib import Path

from blue_team.detection.dataset import training_set
from blue_team.detection.ml import DetectorModel, train

DEFAULT_MODEL_PATH = Path(__file__).resolve().parents[2] / "models" / "blue_rf.joblib"


def train_and_save(path: Path = DEFAULT_MODEL_PATH, n_scenarios: int = 24) -> DetectorModel:
    data = training_set(n_scenarios)
    model = train(data.X, data.y)
    model.save(path)
    return model


def get_model(path: Path = DEFAULT_MODEL_PATH) -> DetectorModel:
    if path.is_file():
        try:
            return DetectorModel.load(path)
        except (ValueError, AttributeError, EOFError):
            pass
    return train_and_save(path)
