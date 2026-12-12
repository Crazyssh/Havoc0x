import sys
import os
import numpy as np

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from src.features.extractor import (
    build_feature_vector, FEATURE_COLUMNS, VULN_CATEGORIES, NUM_FEATURES,
    extract_url_features, extract_header_features, extract_body_features
)
from src.core.classifier import create_model, BugHunterEnsemble, BugHunterLight, NUM_FEATURES as NF, NUM_CLASSES
from src.data.dataset import DatasetBuilder


def demo_feature_extraction():
    """Demo: Extract features from a sample response."""
    print("=" * 60)
    print("  DEMO 1: Feature Extraction")
    print("=" * 60)
    
    sample_url = "https://example.com/api/v1/users?id=123&redirect=https://evil.com"
    sample_headers = {
        "Server": "nginx/1.18.0",
        "X-Powered-By": "PHP/8.1",
        "Content-Type": "text/html",
        "Access-Control-Allow-Origin": "*",
    }
    sample_body = """
    <html>
    <head><title>User Profile</title></head>
    <body>
        <form action="/api/update" method="POST">
            <input type="text" name="username" value="admin">
            <input type="hidden" name="role" value="user">
            <button type="submit">Update</button>
        </form>
        <script>document.getElementById('data').innerHTML = userInput;</script>
        <script>eval(atob('YWxlcnQoMSk='));</script>
        <!-- TODO: remove debug info -->
        <!-- admin password: SuperSecret123! -->
        <a href="/api/v1/admin/users">Admin Panel</a>
        <a href="https://cdn.example.com/lib.js">Script</a>
        Contact: admin@example.com
        Server IP: 192.168.1.100
        Phone: +62 812 3456 7890
    </body>
    </html>
    """
    
    features = build_feature_vector(
        url=sample_url,
        headers=sample_headers,
        body=sample_body,
        status_code=200,
        response_time=0.35,
        content_type="text/html",
    )
    
    print(f"\nURL: {sample_url}")
    print(f"\nExtracted {len(features)} features:")
    print(f"\n  URL Features:")
    url_feats = ["url_length", "path_depth", "has_query", "num_params", "has_id_param",
                 "is_api_endpoint", "url_entropy", "sensitive_path_match"]
    for k in url_feats:
        print(f"    {k:30s}: {features.get(k, 'N/A')}")
    
    print(f"\n  Header Features:")
    hdr_feats = ["num_headers", "missing_security_headers", "server_version_disclosed",
                 "has_x_powered_by", "cors_wildcard", "has_hsts", "has_csp", "has_x_frame_options"]
    for k in hdr_feats:
        print(f"    {k:30s}: {features.get(k, 'N/A')}")
    
    print(f"\n  Body Features:")
    body_feats = ["num_xss_patterns", "num_sqli_patterns", "num_js_danger_patterns",
                  "num_forms", "has_csrf_token", "error_info_leaks", "emails_found",
                  "ips_found", "phones_found", "comments_with_info"]
    for k in body_feats:
        print(f"    {k:30s}: {features.get(k, 'N/A')}")
    
    feature_vec = [features.get(col, 0) for col in FEATURE_COLUMNS]
    print(f"\n  Feature vector length: {len(feature_vec)}")
    return feature_vec


def demo_model_architecture():
    """Demo: Show model architecture."""
    print("\n" + "=" * 60)
    print("  DEMO 2: Model Architecture")
    print("=" * 60)
    
    print(f"\n  Input features: {NF}")
    print(f"  Output classes: {NUM_CLASSES}")
    
    print("\n  [Full Model - BugHunterEnsemble]")
    model_full = create_model("full", "cpu")
    total = sum(p.numel() for p in model_full.parameters())
    trainable = sum(p.numel() for p in model_full.parameters() if p.requires_grad)
    print(f"    Total parameters: {total:,}")
    print(f"    Trainable: {trainable:,}")
    print(f"    Components: FeatureAttention + VulnerabilityClassifier")
    print(f"    Multi-label: Yes (dual head)")
    
    print("\n  [Light Model - BugHunterLight]")
    model_light = create_model("light", "cpu")
    total = sum(p.numel() for p in model_light.parameters())
    print(f"    Total parameters: {total:,}")
    print(f"    Components: Simple 3-layer feedforward")
    print(f"    Multi-label: No (single head)")
    
    return model_full


def demo_inference(feature_vec, model):
    """Demo: Run inference with untrained model."""
    print("\n" + "=" * 60)
    print("  DEMO 3: Model Inference (Untrained - Random Weights)")
    print("=" * 60)
    
    import torch
    
    model.eval()
    features = torch.FloatTensor([feature_vec])
    
    with torch.no_grad():
        class_logits, multi_logits, att_weights = model(features)
    
    probs = torch.softmax(class_logits, dim=1).numpy()[0]
    multi_probs = torch.sigmoid(multi_logits).numpy()[0]
    att = att_weights.numpy()[0]
    
    print(f"\n  Top 5 predicted vulnerabilities:")
    top5 = np.argsort(probs)[::-1][:5]
    for i, idx in enumerate(top5, 1):
        name = VULN_CATEGORIES.get(int(idx), f"class_{idx}")
        conf = probs[idx]
        sev = {0: "SECURE", 1: "LOW", 2: "MEDIUM", 3: "HIGH", 4: "CRITICAL"}
        from src.features.extractor import SEVERITY_MAP
        severity = sev.get(SEVERITY_MAP.get(name, 0), "?")
        print(f"    {i}. {name:25s} | {conf*100:5.1f}% | {severity}")
    
    print(f"\n  Multi-label predictions (threshold > 0.3):")
    for i, p in enumerate(multi_probs):
        if p > 0.3:
            name = VULN_CATEGORIES.get(i, f"class_{i}")
            print(f"    {name:25s}: {p*100:.1f}%")
    
    print(f"\n  Top 10 most attended features:")
    top_att = np.argsort(att)[::-1][:10]
    for idx in top_att:
        if idx < len(FEATURE_COLUMNS):
            print(f"    {FEATURE_COLUMNS[idx]:30s}: {att[idx]:.4f}")


def demo_synthetic_dataset():
    """Demo: Generate synthetic dataset."""
    print("\n" + "=" * 60)
    print("  DEMO 4: Synthetic Dataset Generation")
    print("=" * 60)
    
    builder = DatasetBuilder()
    features, labels, multi_labels = builder.build_synthetic_dataset(num_samples=1500)
    
    print(f"\n  Dataset shape: {features.shape}")
    print(f"  Labels shape: {labels.shape}")
    print(f"  Multi-labels shape: {multi_labels.shape}")
    
    unique, counts = np.unique(labels, return_counts=True)
    print(f"\n  Class distribution:")
    for u, c in zip(unique, counts):
        name = VULN_CATEGORIES.get(int(u), f"class_{u}")
        bar = "#" * (c // 5)
        print(f"    {name:25s}: {c:4d} {bar}")
    
    print(f"\n  Sample feature vector (first 10 values):")
    print(f"    {features[0][:10]}")
    print(f"  Sample label: {VULN_CATEGORIES.get(int(labels[0]))}")
    print(f"  Sample multi-labels: {[VULN_CATEGORIES.get(i) for i, v in enumerate(multi_labels[0]) if v > 0]}")


def main():
    print("\n" + "#" * 60)
    print("#" + " " * 58 + "#")
    print("#        AI BUG HUNTER — Full Pipeline Demo                #")
    print("#" + " " * 58 + "#")
    print("#" * 60)
    
    feature_vec = demo_feature_extraction()
    model = demo_model_architecture()
    demo_inference(feature_vec, model)
    demo_synthetic_dataset()
    
    print("\n" + "=" * 60)
    print("  DEMO COMPLETE")
    print("=" * 60)
    print("\n  Next steps:")
    print("    1. Train the model:  python train.py --mode synthetic --epochs 30")
    print("    2. Scan a website:   python scan.py --url https://target.com")
    print("    3. Evaluate model:   python evaluate.py --model checkpoints/best_model.pth")
    print("    4. Collect data:     python -m src.data.collector --target https://target.com")
    print("=" * 60 + "\n")


if __name__ == "__main__":
    main()
