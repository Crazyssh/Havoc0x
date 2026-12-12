import torch
import torch.nn as nn
import torch.nn.functional as F
import torch.optim as optim
from torch.utils.data import DataLoader
import numpy as np
import os
import json
import time
import logging

from src.core.classifier import create_model, BugHunterEnsemble, BugHunterLight
from src.data.dataset import BugHunterDataset, DatasetBuilder
from src.features.extractor import VULN_CATEGORIES, SEVERITY_MAP

logger = logging.getLogger(__name__)


class BugHunterTrainer:
    def __init__(self, model_type="full", lr=0.001, batch_size=64, epochs=50,
                 device="auto", checkpoint_dir="checkpoints"):
        if device == "auto":
            self.device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
        else:
            self.device = torch.device(device)
        self.model_type = model_type
        self.batch_size = batch_size
        self.epochs = epochs
        self.checkpoint_dir = checkpoint_dir
        os.makedirs(checkpoint_dir, exist_ok=True)
        self.model = create_model(model_type, str(self.device))
        self.optimizer = optim.Adam(self.model.parameters(), lr=lr, weight_decay=1e-5)
        self.scheduler = optim.lr_scheduler.ReduceLROnPlateau(
            self.optimizer, mode="min", patience=5, factor=0.5
        )
        self.criterion_ce = nn.CrossEntropyLoss()
        self.criterion_bce = nn.BCEWithLogitsLoss()
        self.best_val_loss = float("inf")
        self.best_epoch = 0
        self.history = {
            "train_loss": [], "val_loss": [],
            "train_acc": [], "val_acc": [],
            "per_class_metrics": []
        }

    def train(self, train_features, train_labels, train_multi_labels,
              val_features=None, val_labels=None, val_multi_labels=None):
        train_dataset = BugHunterDataset(train_features, train_labels, train_multi_labels)
        train_loader = DataLoader(train_dataset, batch_size=self.batch_size, shuffle=True, drop_last=True, num_workers=4, pin_memory=True)
        has_val = val_features is not None
        if has_val:
            val_dataset = BugHunterDataset(val_features, val_labels, val_multi_labels)
            val_loader = DataLoader(val_dataset, batch_size=self.batch_size, shuffle=False)
        patience_counter = 0
        early_stop_patience = 10
        start_time = time.time()
        for epoch in range(1, self.epochs + 1):
            self.model.train()
            running_loss = 0.0
            correct = 0
            total = 0
            for batch_idx, (features, labels, multi_labels) in enumerate(train_loader):
                features = features.to(self.device)
                labels = labels.to(self.device)
                multi_labels = multi_labels.to(self.device)
                self.optimizer.zero_grad()
                if isinstance(self.model, BugHunterEnsemble):
                    class_logits, multi_logits, _ = self.model(features)
                else:
                    class_logits = self.model(features)
                    multi_logits = None
                loss = self.criterion_ce(class_logits, labels)
                if multi_logits is not None:
                    loss += 0.3 * self.criterion_bce(multi_logits, multi_labels)
                loss.backward()
                torch.nn.utils.clip_grad_norm_(self.model.parameters(), max_norm=1.0)
                self.optimizer.step()
                running_loss += loss.item() * features.size(0)
                _, predicted = class_logits.max(1)
                total += labels.size(0)
                correct += predicted.eq(labels).sum().item()
            train_loss = running_loss / total
            train_acc = correct / total
            self.history["train_loss"].append(train_loss)
            self.history["train_acc"].append(train_acc)
            val_loss, val_acc = 0.0, 0.0
            if has_val:
                val_loss, val_acc, val_metrics = self.evaluate_loader(val_loader)
                self.history["val_loss"].append(val_loss)
                self.history["val_acc"].append(val_acc)
                self.history["per_class_metrics"].append(val_metrics)
                self.scheduler.step(val_loss)
                if val_loss < self.best_val_loss:
                    self.best_val_loss = val_loss
                    self.best_epoch = epoch
                    patience_counter = 0
                    self.save_checkpoint("best_model")
                else:
                    patience_counter += 1
                if patience_counter >= early_stop_patience:
                    print(f"Early stopping at epoch {epoch}. Best epoch: {self.best_epoch}")
                    break
            elapsed = time.time() - start_time
            lr = self.optimizer.param_groups[0]["lr"]
            print(f"Epoch {epoch}/{self.epochs} | "
                  f"Train Loss: {train_loss:.4f} Acc: {train_acc:.4f} | "
                  f"Val Loss: {val_loss:.4f} Acc: {val_acc:.4f} | "
                  f"LR: {lr:.6f} | Time: {elapsed:.1f}s")
        self.save_checkpoint("final_model")
        return self.history

    def evaluate_loader(self, loader):
        self.model.eval()
        running_loss = 0.0
        correct = 0
        total = 0
        all_preds = []
        all_labels = []
        with torch.no_grad():
            for features, labels, multi_labels in loader:
                features = features.to(self.device)
                labels = labels.to(self.device)
                multi_labels = multi_labels.to(self.device)
                if isinstance(self.model, BugHunterEnsemble):
                    class_logits, multi_logits, _ = self.model(features)
                else:
                    class_logits = self.model(features)
                loss = self.criterion_ce(class_logits, labels)
                running_loss += loss.item() * features.size(0)
                _, predicted = class_logits.max(1)
                total += labels.size(0)
                correct += predicted.eq(labels).sum().item()
                all_preds.extend(predicted.cpu().numpy())
                all_labels.extend(labels.cpu().numpy())
        loss = running_loss / total
        acc = correct / total
        per_class = self._compute_per_class(all_preds, all_labels)
        return loss, acc, per_class

    def evaluate(self, features, labels, multi_labels):
        dataset = BugHunterDataset(features, labels, multi_labels)
        loader = DataLoader(dataset, batch_size=self.batch_size, shuffle=False)
        loss, acc, per_class = self.evaluate_loader(loader)
        all_preds = self.predict(features)[0]
        cm = self._confusion_matrix(all_preds, labels, len(VULN_CATEGORIES))
        return {
            "accuracy": acc,
            "loss": loss,
            "per_class_precision": per_class["precision"],
            "per_class_recall": per_class["recall"],
            "per_class_f1": per_class["f1"],
            "confusion_matrix": cm.tolist(),
            "f1_weighted": per_class["weighted_f1"],
        }

    def predict(self, features_array):
        self.model.eval()
        if isinstance(features_array, np.ndarray):
            features_tensor = torch.FloatTensor(features_array)
        else:
            features_tensor = features_array
        features_tensor = features_tensor.to(self.device)
        with torch.no_grad():
            if isinstance(self.model, BugHunterEnsemble):
                class_logits, multi_logits, att = self.model(features_tensor)
            else:
                class_logits = self.model(features_tensor)
                multi_logits = None
        probs = F.softmax(class_logits, dim=1)
        _, predicted = class_logits.max(1)
        result = (predicted.cpu().numpy(), probs.cpu().numpy())
        if multi_logits is not None:
            result = result + (torch.sigmoid(multi_logits).cpu().numpy(),)
        return result

    def save_checkpoint(self, name="best_model"):
        path = os.path.join(self.checkpoint_dir, f"{name}.pth")
        torch.save({
            "model_state": self.model.state_dict(),
            "optimizer_state": self.optimizer.state_dict(),
            "model_type": self.model_type,
            "best_val_loss": self.best_val_loss,
            "best_epoch": self.best_epoch,
        }, path)
        logger.info(f"Checkpoint saved: {path}")

    def load_checkpoint(self, name="best_model"):
        path = os.path.join(self.checkpoint_dir, f"{name}.pth")
        if not os.path.exists(path):
            logger.warning(f"Checkpoint not found: {path}")
            return
        checkpoint = torch.load(path, map_location=self.device)
        self.model.load_state_dict(checkpoint["model_state"])
        self.optimizer.load_state_dict(checkpoint["optimizer_state"])
        self.best_val_loss = checkpoint.get("best_val_loss", float("inf"))
        self.best_epoch = checkpoint.get("best_epoch", 0)
        logger.info(f"Checkpoint loaded: {path}")

    def export_model(self, path):
        torch.save(self.model.state_dict(), path)
        logger.info(f"Model exported: {path}")

    def _compute_per_class(self, preds, labels):
        num_classes = len(VULN_CATEGORIES)
        precision = {}
        recall = {}
        f1 = {}
        for c in range(num_classes):
            tp = sum(1 for p, l in zip(preds, labels) if p == c and l == c)
            fp = sum(1 for p, l in zip(preds, labels) if p == c and l != c)
            fn = sum(1 for p, l in zip(preds, labels) if p != c and l == c)
            p = tp / (tp + fp) if (tp + fp) > 0 else 0.0
            r = tp / (tp + fn) if (tp + fn) > 0 else 0.0
            f = 2 * p * r / (p + r) if (p + r) > 0 else 0.0
            name = VULN_CATEGORIES.get(c, f"class_{c}")
            precision[name] = round(p, 4)
            recall[name] = round(r, 4)
            f1[name] = round(f, 4)
        support = {}
        for l in labels:
            name = VULN_CATEGORIES.get(int(l), f"class_{l}")
            support[name] = support.get(name, 0) + 1
        weighted_f1 = sum(f1.get(VULN_CATEGORIES.get(c, ""), 0) * support.get(VULN_CATEGORIES.get(c, ""), 0)
                          for c in range(num_classes)) / max(len(labels), 1)
        return {"precision": precision, "recall": recall, "f1": f1, "weighted_f1": round(weighted_f1, 4)}

    def _confusion_matrix(self, preds, labels, num_classes):
        cm = np.zeros((num_classes, num_classes), dtype=int)
        for p, l in zip(preds, labels):
            cm[int(l)][int(p)] += 1
        return cm


import torch.nn.functional as F