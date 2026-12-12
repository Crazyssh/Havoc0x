import torch
import torch.nn as nn

import torch.nn.functional as F

# Source of truth for the feature space. The extractor defines exactly which
# features are produced (FEATURE_COLUMNS) and how many vulnerability classes
# exist (VULN_CATEGORIES). Keeping these in sync avoids the shape mismatch that
# previously existed between the extractor and the hardcoded values here.
# NOTE: NUM_FEATURES is always imported dynamically from the extractor, so adding
# new features (e.g. the 2026 bug-trend features, bringing the total to 172)
# is picked up automatically at train time without touching this file.
try:
    from src.features.extractor import NUM_FEATURES as _EXTRACTOR_NUM_FEATURES
    from src.features.extractor import VULN_CATEGORIES as _EXTRACTOR_VULN_CATEGORIES

    NUM_FEATURES = _EXTRACTOR_NUM_FEATURES
    NUM_CLASSES = len(_EXTRACTOR_VULN_CATEGORIES)
except Exception:  # pragma: no cover - fallback if extractor import fails
    NUM_FEATURES = 172
    NUM_CLASSES = 20




class FeatureAttention(nn.Module):
    def __init__(self, in_features=NUM_FEATURES, reduction=None):
        super().__init__()
        if reduction is None:
            # Scale the squeeze-and-excitation bottleneck with the input size
            # so it stays sensible across differently sized feature spaces.
            reduction = max(8, in_features // 4)
        self.fc1 = nn.Linear(in_features, reduction)
        self.fc2 = nn.Linear(reduction, in_features)


    def forward(self, x):
        w = F.relu(self.fc1(x))
        w = torch.sigmoid(self.fc2(w))
        return x * w, w


class VulnerabilityClassifier(nn.Module):
    def __init__(self, in_features=NUM_FEATURES, num_classes=NUM_CLASSES):

        super().__init__()
        self.bn_input = nn.BatchNorm1d(in_features)
        self.fc1 = nn.Linear(in_features, 256)
        self.bn1 = nn.BatchNorm1d(256)
        self.fc2 = nn.Linear(256, 128)
        self.bn2 = nn.BatchNorm1d(128)
        self.fc3 = nn.Linear(128, 64)
        self.bn3 = nn.BatchNorm1d(64)
        self.fc_out = nn.Linear(64, num_classes)
        self.fc_multi = nn.Linear(64, num_classes)
        self.dropout1 = nn.Dropout(0.3)
        self.dropout2 = nn.Dropout(0.2)
        self.dropout3 = nn.Dropout(0.1)
        self.skip1 = nn.Linear(in_features, 128)
        self.skip2 = nn.Linear(128, 64)

    def forward(self, x):
        x = self.bn_input(x)
        h1 = self.dropout1(F.relu(self.bn1(self.fc1(x))))
        h2 = self.dropout2(F.relu(self.bn2(self.fc2(h1) + self.skip1(x))))
        h3 = self.dropout3(F.relu(self.bn3(self.fc3(h2) + self.skip2(h2))))
        class_logits = self.fc_out(h3)
        multi_logits = self.fc_multi(h3)
        return class_logits, multi_logits


class BugHunterEnsemble(nn.Module):
    def __init__(self, in_features=NUM_FEATURES, num_classes=NUM_CLASSES, attention_reduction=None):
        super().__init__()
        self.attention = FeatureAttention(in_features, attention_reduction)
        self.classifier = VulnerabilityClassifier(in_features, num_classes)



    def forward(self, x):
        x_att, att_weights = self.attention(x)
        class_logits, multi_logits = self.classifier(x_att)
        return class_logits, multi_logits, att_weights


class BugHunterLight(nn.Module):
    def __init__(self, in_features=150, num_classes=20):
        super().__init__()
        self.fc1 = nn.Linear(in_features, 64)
        self.fc2 = nn.Linear(64, 32)
        self.fc3 = nn.Linear(32, num_classes)
        self.dropout = nn.Dropout(0.2)

    def forward(self, x):
        x = F.relu(self.fc1(x))
        x = self.dropout(F.relu(self.fc2(x)))
        return self.fc3(x)


def create_model(model_type="full", device="cpu"):
    if device == "auto":
        device = "cuda" if torch.cuda.is_available() else "cpu"
    if model_type == "full":
        model = BugHunterEnsemble(NUM_FEATURES, NUM_CLASSES)
    elif model_type == "light":
        model = BugHunterLight(NUM_FEATURES, NUM_CLASSES)
    else:
        raise ValueError(f"Unknown model type: {model_type}")
    return model.to(device)


def _unwrap_state_dict(checkpoint):
    """Return the raw state_dict from a checkpoint that may be wrapped."""
    if isinstance(checkpoint, dict) and "model_state" in checkpoint:
        return checkpoint["model_state"]
    return checkpoint


def infer_dims_from_state_dict(state_dict):
    """Detect architecture dims from a checkpoint.

    Returns a dict with ``in_features``, ``num_classes``, ``model_type`` and
    (for full models) ``attention_reduction``. Older checkpoints were trained
    with different dimensions (e.g. 70 input features / 15 classes / reduction
    32) than the current defaults, so reading the actual tensor shapes lets us
    rebuild a matching architecture instead of raising a size-mismatch error.
    """
    state_dict = _unwrap_state_dict(state_dict)

    # "full" (BugHunterEnsemble) checkpoints prefix layers with "classifier."
    if "classifier.fc1.weight" in state_dict:
        in_features = state_dict["classifier.fc1.weight"].shape[1]
        num_classes = state_dict["classifier.fc_out.weight"].shape[0]
        attention_reduction = None
        if "attention.fc1.weight" in state_dict:
            attention_reduction = state_dict["attention.fc1.weight"].shape[0]
        return {
            "in_features": in_features,
            "num_classes": num_classes,
            "model_type": "full",
            "attention_reduction": attention_reduction,
        }

    # "light" (BugHunterLight) checkpoints have top-level fc1/fc3.
    if "fc1.weight" in state_dict and "fc3.weight" in state_dict:
        in_features = state_dict["fc1.weight"].shape[1]
        num_classes = state_dict["fc3.weight"].shape[0]
        return {
            "in_features": in_features,
            "num_classes": num_classes,
            "model_type": "light",
            "attention_reduction": None,
        }

    # Fallback to current defaults if the structure is unrecognized.
    return {
        "in_features": NUM_FEATURES,
        "num_classes": NUM_CLASSES,
        "model_type": "full",
        "attention_reduction": None,
    }


def build_model_from_state_dict(checkpoint, device="cpu"):
    """Build a model that structurally matches the given checkpoint and load it.

    Returns (model, in_features, num_classes, model_type). Callers can use
    ``in_features`` to pad/truncate their feature vectors so inference works
    regardless of which checkpoint (old 70-feature or new 157-feature) is used.
    """
    if device == "auto":
        device = "cuda" if torch.cuda.is_available() else "cpu"
    state_dict = _unwrap_state_dict(checkpoint)
    dims = infer_dims_from_state_dict(state_dict)
    in_features = dims["in_features"]
    num_classes = dims["num_classes"]
    model_type = dims["model_type"]
    if model_type == "light":
        model = BugHunterLight(in_features, num_classes)
    else:
        model = BugHunterEnsemble(
            in_features, num_classes, attention_reduction=dims["attention_reduction"]
        )
    model.load_state_dict(state_dict)
    model.eval()
    return model.to(device), in_features, num_classes, model_type


