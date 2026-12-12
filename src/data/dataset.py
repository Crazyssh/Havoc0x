import json
import os
import re
import random
import numpy as np
from typing import Dict, List, Tuple, Optional
from torch.utils.data import Dataset, DataLoader
import torch

from src.features.extractor import (
    build_feature_vector, FEATURE_COLUMNS,
    VULN_CATEGORIES, SEVERITY_MAP
)
NUM_FEATURES = len(FEATURE_COLUMNS)


class BugHunterDataset(Dataset):
    def __init__(self, features: np.ndarray, labels: np.ndarray, multi_labels: Optional[np.ndarray] = None):
        self.features = torch.FloatTensor(features)
        self.labels = torch.LongTensor(labels)
        self.multi_labels = torch.FloatTensor(multi_labels) if multi_labels is not None else None

    def __len__(self):
        return len(self.labels)

    def __getitem__(self, idx):
        if self.multi_labels is not None:
            return self.features[idx], self.labels[idx], self.multi_labels[idx]
        return self.features[idx], self.labels[idx]


class DatasetBuilder:
    def __init__(self, dataset_dir: str = "datasets"):
        self.dataset_dir = dataset_dir
        os.makedirs(dataset_dir, exist_ok=True)

    def build_from_scans(self, scan_results_path: str) -> Tuple[np.ndarray, np.ndarray, np.ndarray]:
        with open(scan_results_path, "r", encoding="utf-8") as f:
            records = json.load(f)

        features_list = []
        labels = []
        multi_labels = []

        for record in records:
            feat = build_feature_vector(
                url=record.get("url", ""),
                headers=record.get("headers", {}),
                body=record.get("body", ""),
                status_code=record.get("status_code", 0),
                response_time=record.get("response_time", 0),
                content_type=record.get("content_type", ""),
                dns_data=record.get("dns_data"),
            )
            feature_vec = [feat.get(col, 0) for col in FEATURE_COLUMNS]
            features_list.append(feature_vec)

            vuln_type = record.get("label", "secure")
            label_idx = _get_label_index(vuln_type)
            labels.append(label_idx)

            multi = _build_multi_hot(record.get("vuln_types", [vuln_type]))
            multi_labels.append(multi)

        return np.array(features_list, dtype=np.float32), np.array(labels), np.array(multi_labels, dtype=np.float32)

    def build_synthetic_dataset(self, num_samples: int = 10000, seed: int = 42) -> Tuple[np.ndarray, np.ndarray, np.ndarray]:
        random.seed(seed)
        np.random.seed(seed)

        features_list = []
        labels = []
        multi_labels = []

        generators = [
            self._gen_secure,
            self._gen_xss,
            self._gen_sqli,
            self._gen_csrf_missing,
            self._gen_idor,
            self._gen_info_leak,
            self._gen_misconfig,
            self._gen_auth_bypass,
            self._gen_ssrf,
            self._gen_open_redirect,
            self._gen_session_fixation,
            self._gen_clickjacking,
            self._gen_cors_misconfig,
            self._gen_rate_limit_missing,
            self._gen_sensitive_data,
            self._gen_host_header_spoof,
            self._gen_mass_assignment,
            self._gen_command_injection,
            self._gen_hardcoded_credentials,
            self._gen_unauthenticated_access,
        ]

        per_class = num_samples // len(generators)

        for gen_func in generators:
            for _ in range(per_class):
                feat_vec, label_idx, multi = gen_func()
                features_list.append(feat_vec)
                labels.append(label_idx)
                multi_labels.append(multi)

        remaining = num_samples - len(labels)
        for _ in range(remaining):
            gen = random.choice(generators)
            feat_vec, label_idx, multi = gen()
            features_list.append(feat_vec)
            labels.append(label_idx)
            multi_labels.append(multi)

        combined = list(zip(features_list, labels, multi_labels))
        random.shuffle(combined)
        features_list, labels, multi_labels = zip(*combined)

        return (
            np.array(features_list, dtype=np.float32),
            np.array(labels),
            np.array(multi_labels, dtype=np.float32),
        )

    def _base_features(self) -> Dict[str, float]:
        return {col: 0.0 for col in FEATURE_COLUMNS}

    def _gen_secure(self) -> Tuple[List[float], int, List[float]]:
        f = self._base_features()
        f["url_length"] = random.randint(20, 80)
        f["path_depth"] = random.randint(1, 3)
        f["num_headers"] = random.randint(10, 20)
        f["missing_security_headers"] = random.randint(0, 1)
        f["missing_security_ratio"] = f["missing_security_headers"] / 7
        f["has_server_header"] = 1
        f["server_version_disclosed"] = 0
        f["has_hsts"] = 1
        f["has_csp"] = 1
        f["has_x_frame_options"] = 1
        f["has_x_content_type"] = 1
        f["has_referrer_policy"] = 1
        f["has_csrf_token"] = 1
        f["cookie_flags_score"] = random.uniform(0.6, 1.0)
        f["status_code"] = 200
        f["is_success"] = 1
        f["response_time_ms"] = random.uniform(50, 500)
        f["is_html"] = 1
        f["body_length"] = random.randint(5000, 50000)
        f["body_size_kb"] = f["body_length"] / 1024
        f["body_entropy"] = random.uniform(3.5, 5.0)
        f["has_mx"] = 1
        f["has_spf"] = 1
        f["has_dmarc"] = 1
        vec = [f.get(col, 0) for col in FEATURE_COLUMNS]
        return vec, 0, [1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0]

    def _gen_xss(self) -> Tuple[List[float], int, List[float]]:
        f = self._base_features()
        f["url_length"] = random.randint(30, 200)
        f["path_depth"] = random.randint(1, 4)
        f["has_query"] = 1
        f["num_params"] = random.randint(1, 5)
        f["num_headers"] = random.randint(5, 15)
        f["missing_security_headers"] = random.randint(3, 7)
        f["missing_security_ratio"] = f["missing_security_headers"] / 7
        f["has_csp"] = 0
        f["has_x_content_type"] = 0
        f["num_xss_patterns"] = random.randint(2, 10)
        f["num_scripts"] = random.randint(1, 5)
        f["inline_event_handlers"] = random.randint(1, 4)
        f["has_csrf_token"] = random.choice([0, 0, 1])
        f["num_forms"] = random.randint(1, 3)
        f["num_inputs"] = random.randint(2, 8)
        f["status_code"] = 200
        f["is_success"] = 1
        f["response_time_ms"] = random.uniform(50, 800)
        f["is_html"] = 1
        f["body_length"] = random.randint(3000, 30000)
        f["body_size_kb"] = f["body_length"] / 1024
        vec = [f.get(col, 0) for col in FEATURE_COLUMNS]
        return vec, 1, [0,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0]

    def _gen_sqli(self) -> Tuple[List[float], int, List[float]]:
        f = self._base_features()
        f["url_length"] = random.randint(50, 300)
        f["has_query"] = 1
        f["num_params"] = random.randint(1, 6)
        f["has_id_param"] = 1
        f["has_encoded_chars"] = random.choice([0, 1, 1])
        f["special_char_ratio"] = random.uniform(0.05, 0.2)
        f["num_sqli_patterns"] = random.randint(2, 8)
        f["error_info_leaks"] = random.randint(1, 5)
        f["num_headers"] = random.randint(5, 12)
        f["missing_security_headers"] = random.randint(4, 7)
        f["missing_security_ratio"] = f["missing_security_headers"] / 7
        f["status_code"] = random.choice([200, 200, 500])
        f["is_success"] = 1 if f["status_code"] == 200 else 0
        f["is_server_error"] = 1 if f["status_code"] == 500 else 0
        f["response_time_ms"] = random.uniform(100, 2000)
        f["is_html"] = 1
        f["body_length"] = random.randint(1000, 20000)
        f["body_size_kb"] = f["body_length"] / 1024
        vec = [f.get(col, 0) for col in FEATURE_COLUMNS]
        return vec, 2, [0,0,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0]

    def _gen_csrf_missing(self) -> Tuple[List[float], int, List[float]]:
        f = self._base_features()
        f["url_length"] = random.randint(30, 100)
        f["is_api_endpoint"] = 1
        f["num_headers"] = random.randint(5, 12)
        f["missing_security_headers"] = random.randint(2, 5)
        f["missing_security_ratio"] = f["missing_security_headers"] / 7
        f["num_forms"] = random.randint(1, 4)
        f["num_inputs"] = random.randint(2, 10)
        f["has_csrf_token"] = 0
        f["has_hidden_inputs"] = 1
        f["status_code"] = 200
        f["is_success"] = 1
        f["is_json"] = random.choice([0, 1])
        f["response_time_ms"] = random.uniform(50, 500)
        f["body_length"] = random.randint(500, 10000)
        f["body_size_kb"] = f["body_length"] / 1024
        vec = [f.get(col, 0) for col in FEATURE_COLUMNS]
        return vec, 3, [0,0,0,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0]

    def _gen_idor(self) -> Tuple[List[float], int, List[float]]:
        f = self._base_features()
        f["url_length"] = random.randint(40, 150)
        f["has_query"] = 1
        f["num_params"] = random.randint(1, 4)
        f["has_id_param"] = 1
        f["is_api_endpoint"] = 1
        f["num_headers"] = random.randint(5, 12)
        f["missing_security_headers"] = random.randint(2, 6)
        f["missing_security_ratio"] = f["missing_security_headers"] / 7
        f["status_code"] = 200
        f["is_success"] = 1
        f["is_json"] = 1
        f["response_time_ms"] = random.uniform(30, 300)
        f["body_length"] = random.randint(100, 5000)
        f["body_size_kb"] = f["body_length"] / 1024
        vec = [f.get(col, 0) for col in FEATURE_COLUMNS]
        return vec, 4, [0,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0]

    def _gen_info_leak(self) -> Tuple[List[float], int, List[float]]:
        f = self._base_features()
        f["url_length"] = random.randint(20, 80)
        f["num_headers"] = random.randint(8, 15)
        f["has_server_header"] = 1
        f["server_version_disclosed"] = 1
        f["has_x_powered_by"] = 1
        f["powered_by_discloses_tech"] = 1
        f["missing_security_headers"] = random.randint(3, 6)
        f["missing_security_ratio"] = f["missing_security_headers"] / 7
        f["error_info_leaks"] = random.randint(1, 4)
        f["emails_found"] = random.randint(0, 3)
        f["ips_found"] = random.randint(0, 2)
        f["comments_with_info"] = 1
        f["num_comments"] = random.randint(1, 5)
        f["status_code"] = random.choice([200, 403, 500])
        f["response_time_ms"] = random.uniform(50, 500)
        f["is_html"] = 1
        f["body_length"] = random.randint(2000, 20000)
        f["body_size_kb"] = f["body_length"] / 1024
        vec = [f.get(col, 0) for col in FEATURE_COLUMNS]
        return vec, 5, [0,0,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0]

    def _gen_misconfig(self) -> Tuple[List[float], int, List[float]]:
        f = self._base_features()
        f["url_length"] = random.randint(15, 60)
        f["sensitive_path_match"] = random.randint(1, 3)
        f["num_headers"] = random.randint(3, 10)
        f["missing_security_headers"] = random.randint(5, 7)
        f["missing_security_ratio"] = f["missing_security_headers"] / 7
        f["has_server_header"] = 1
        f["server_version_disclosed"] = 1
        f["has_x_powered_by"] = 1
        f["status_code"] = random.choice([200, 301, 302, 403])
        f["is_redirect"] = 1 if 300 <= f["status_code"] < 400 else 0
        f["response_time_ms"] = random.uniform(20, 300)
        f["body_length"] = random.randint(100, 5000)
        f["body_size_kb"] = f["body_length"] / 1024
        vec = [f.get(col, 0) for col in FEATURE_COLUMNS]
        return vec, 6, [0,0,0,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0,0,0]

    def _gen_auth_bypass(self) -> Tuple[List[float], int, List[float]]:
        f = self._base_features()
        f["url_length"] = random.randint(30, 120)
        f["is_api_endpoint"] = 1
        f["has_query"] = 1
        f["num_params"] = random.randint(1, 4)
        f["num_headers"] = random.randint(5, 10)
        f["missing_security_headers"] = random.randint(4, 7)
        f["missing_security_ratio"] = f["missing_security_headers"] / 7
        f["has_csrf_token"] = 0
        f["cookie_flags_score"] = random.uniform(0, 0.3)
        f["status_code"] = 200
        f["is_success"] = 1
        f["is_json"] = 1
        f["response_time_ms"] = random.uniform(30, 200)
        f["body_length"] = random.randint(50, 3000)
        f["body_size_kb"] = f["body_length"] / 1024
        vec = [f.get(col, 0) for col in FEATURE_COLUMNS]
        return vec, 7, [0,0,0,0,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0,0]

    def _gen_ssrf(self) -> Tuple[List[float], int, List[float]]:
        f = self._base_features()
        f["url_length"] = random.randint(40, 200)
        f["has_query"] = 1
        f["num_params"] = random.randint(1, 4)
        f["is_api_endpoint"] = 1
        f["has_encoded_chars"] = 1
        f["num_headers"] = random.randint(5, 12)
        f["missing_security_headers"] = random.randint(3, 6)
        f["missing_security_ratio"] = f["missing_security_headers"] / 7
        f["status_code"] = random.choice([200, 400, 500])
        f["is_success"] = 1 if f["status_code"] == 200 else 0
        f["response_time_ms"] = random.uniform(100, 3000)
        f["is_json"] = 1
        f["body_length"] = random.randint(50, 5000)
        f["body_size_kb"] = f["body_length"] / 1024
        vec = [f.get(col, 0) for col in FEATURE_COLUMNS]
        return vec, 8, [0,0,0,0,0,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0]

    def _gen_open_redirect(self) -> Tuple[List[float], int, List[float]]:
        f = self._base_features()
        f["url_length"] = random.randint(30, 150)
        f["has_query"] = 1
        f["num_params"] = random.randint(1, 3)
        f["num_headers"] = random.randint(5, 12)
        f["missing_security_headers"] = random.randint(2, 5)
        f["missing_security_ratio"] = f["missing_security_headers"] / 7
        f["has_hsts"] = 0
        f["status_code"] = 302
        f["is_redirect"] = 1
        f["response_time_ms"] = random.uniform(30, 300)
        f["body_length"] = random.randint(100, 2000)
        f["body_size_kb"] = f["body_length"] / 1024
        vec = [f.get(col, 0) for col in FEATURE_COLUMNS]
        return vec, 9, [0,0,0,0,0,0,0,0,0,1,0,0,0,0,0,0,0,0,0,0]

    def _gen_session_fixation(self) -> Tuple[List[float], int, List[float]]:
        f = self._base_features()
        f["url_length"] = random.randint(20, 100)
        f["num_headers"] = random.randint(5, 12)
        f["missing_security_headers"] = random.randint(3, 6)
        f["missing_security_ratio"] = f["missing_security_headers"] / 7
        f["cookie_flags_score"] = random.uniform(0, 0.3)
        f["has_hsts"] = 0
        f["has_csrf_token"] = random.choice([0, 1])
        f["status_code"] = 200
        f["is_success"] = 1
        f["is_html"] = 1
        f["body_length"] = random.randint(2000, 15000)
        f["body_size_kb"] = f["body_length"] / 1024
        f["has_password_field"] = 1
        vec = [f.get(col, 0) for col in FEATURE_COLUMNS]
        return vec, 10, [0,0,0,0,0,0,0,0,0,0,1,0,0,0,0,0,0,0,0,0]

    def _gen_clickjacking(self) -> Tuple[List[float], int, List[float]]:
        f = self._base_features()
        f["url_length"] = random.randint(20, 100)
        f["num_headers"] = random.randint(5, 12)
        f["missing_security_headers"] = random.randint(4, 7)
        f["missing_security_ratio"] = f["missing_security_headers"] / 7
        f["has_x_frame_options"] = 0
        f["has_csp"] = 0
        f["status_code"] = 200
        f["is_success"] = 1
        f["is_html"] = 1
        f["body_length"] = random.randint(3000, 25000)
        f["body_size_kb"] = f["body_length"] / 1024
        f["num_iframes"] = random.randint(0, 2)
        vec = [f.get(col, 0) for col in FEATURE_COLUMNS]
        return vec, 11, [0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,0,0,0,0,0]

    def _gen_cors_misconfig(self) -> Tuple[List[float], int, List[float]]:
        f = self._base_features()
        f["url_length"] = random.randint(20, 80)
        f["is_api_endpoint"] = 1
        f["num_headers"] = random.randint(8, 15)
        f["has_cors"] = 1
        f["cors_wildcard"] = 1
        f["cors_allows_auth_header"] = random.choice([0, 1, 1])
        f["cors_null_allowed"] = random.choice([0, 1])
        f["missing_security_headers"] = random.randint(2, 5)
        f["missing_security_ratio"] = f["missing_security_headers"] / 7
        f["status_code"] = 200
        f["is_success"] = 1
        f["is_json"] = 1
        f["response_time_ms"] = random.uniform(30, 300)
        f["body_length"] = random.randint(50, 3000)
        f["body_size_kb"] = f["body_length"] / 1024
        vec = [f.get(col, 0) for col in FEATURE_COLUMNS]
        return vec, 12, [0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,0,0,0,0]

    def _gen_rate_limit_missing(self) -> Tuple[List[float], int, List[float]]:
        f = self._base_features()
        f["url_length"] = random.randint(20, 80)
        f["is_api_endpoint"] = 1
        f["num_headers"] = random.randint(5, 10)
        f["missing_security_headers"] = random.randint(3, 6)
        f["missing_security_ratio"] = f["missing_security_headers"] / 7
        f["has_csrf_token"] = 0
        f["status_code"] = 200
        f["is_success"] = 1
        f["is_json"] = 1
        f["response_time_ms"] = random.uniform(20, 150)
        f["body_length"] = random.randint(20, 1000)
        f["body_size_kb"] = f["body_length"] / 1024
        vec = [f.get(col, 0) for col in FEATURE_COLUMNS]
        return vec, 13, [0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,0,0,0]

    def _gen_sensitive_data(self) -> Tuple[List[float], int, List[float]]:
        f = self._base_features()
        f["url_length"] = random.randint(30, 100)
        f["sensitive_path_match"] = random.randint(1, 4)
        f["num_headers"] = random.randint(5, 12)
        f["missing_security_headers"] = random.randint(3, 7)
        f["missing_security_ratio"] = f["missing_security_headers"] / 7
        f["emails_found"] = random.randint(1, 10)
        f["ips_found"] = random.randint(1, 5)
        f["phones_found"] = random.randint(0, 5)
        f["error_info_leaks"] = random.randint(1, 5)
        f["base64_strings"] = random.randint(1, 8)
        f["status_code"] = 200
        f["is_success"] = 1
        f["response_time_ms"] = random.uniform(50, 500)
        f["is_html"] = 1
        f["body_length"] = random.randint(3000, 30000)
        f["body_size_kb"] = f["body_length"] / 1024
        vec = [f.get(col, 0) for col in FEATURE_COLUMNS]
        return vec, 14, [0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,0,0]

    def _gen_host_header_spoof(self) -> Tuple[List[float], int, List[float]]:
        f = self._base_features()
        f["url_length"] = random.randint(20, 120)
        f["path_depth"] = random.randint(1, 5)
        f["is_api_endpoint"] = 1
        f["num_headers"] = random.randint(6, 15)
        f["missing_security_headers"] = random.randint(3, 6)
        f["missing_security_ratio"] = f["missing_security_headers"] / 7
        f["has_host_spoof_headers"] = 1
        f["has_server_header"] = 1
        f["server_version_disclosed"] = 1
        f["has_local_only_bypass"] = random.choice([0, 1, 1])
        f["host_header_manipulation"] = random.choice([0, 1, 1])
        f["has_cors"] = random.choice([0, 1])
        f["cors_wildcard"] = random.choice([0, 0, 1])
        f["status_code"] = random.choice([200, 200, 401, 403])
        f["is_success"] = 1 if f["status_code"] == 200 else 0
        f["is_json"] = 1
        f["response_time_ms"] = random.uniform(20, 300)
        f["body_length"] = random.randint(50, 5000)
        f["body_size_kb"] = f["body_length"] / 1024
        vec = [f.get(col, 0) for col in FEATURE_COLUMNS]
        return vec, 15, [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,0]

    def _gen_mass_assignment(self) -> Tuple[List[float], int, List[float]]:
        f = self._base_features()
        f["url_length"] = random.randint(20, 100)
        f["is_api_endpoint"] = 1
        f["num_headers"] = random.randint(5, 12)
        f["missing_security_headers"] = random.randint(2, 5)
        f["missing_security_ratio"] = f["missing_security_headers"] / 7
        f["num_mass_assignment_indicators"] = random.randint(1, 4)
        f["has_role_field_in_form"] = random.choice([0, 1, 1])
        f["has_password_in_body"] = random.choice([0, 1])
        f["has_csrf_token"] = random.choice([0, 0, 1])
        f["status_code"] = random.choice([200, 200, 401])
        f["is_success"] = 1 if f["status_code"] == 200 else 0
        f["is_json"] = 1
        f["response_time_ms"] = random.uniform(20, 200)
        f["body_length"] = random.randint(20, 2000)
        f["body_size_kb"] = f["body_length"] / 1024
        vec = [f.get(col, 0) for col in FEATURE_COLUMNS]
        return vec, 16, [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0]

    def _gen_command_injection(self) -> Tuple[List[float], int, List[float]]:
        f = self._base_features()
        f["url_length"] = random.randint(30, 200)
        f["has_query"] = 1
        f["num_params"] = random.randint(1, 4)
        f["is_api_endpoint"] = 1
        f["has_cmd_injection_chars"] = 1
        f["num_cmd_injection_patterns"] = random.randint(1, 5)
        f["num_headers"] = random.randint(5, 12)
        f["missing_security_headers"] = random.randint(4, 7)
        f["missing_security_ratio"] = f["missing_security_headers"] / 7
        f["error_info_leaks"] = random.randint(1, 4)
        f["has_server_header"] = 1
        f["server_version_disclosed"] = 1
        f["stack_trace_in_body"] = random.choice([0, 1, 1])
        f["error_disclosure_in_response"] = random.choice([0, 1, 1])
        f["status_code"] = random.choice([200, 400, 500])
        f["is_success"] = 1 if f["status_code"] == 200 else 0
        f["is_server_error"] = 1 if f["status_code"] == 500 else 0
        f["response_time_ms"] = random.uniform(100, 3000)
        f["is_json"] = random.choice([0, 1])
        f["body_length"] = random.randint(100, 10000)
        f["body_size_kb"] = f["body_length"] / 1024
        vec = [f.get(col, 0) for col in FEATURE_COLUMNS]
        return vec, 17, [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0]

    def _gen_hardcoded_credentials(self) -> Tuple[List[float], int, List[float]]:
        f = self._base_features()
        f["url_length"] = random.randint(20, 80)
        f["path_depth"] = random.randint(1, 3)
        f["num_headers"] = random.randint(5, 12)
        f["missing_security_headers"] = random.randint(3, 6)
        f["missing_security_ratio"] = f["missing_security_headers"] / 7
        f["num_hardcoded_cred_patterns"] = random.randint(1, 4)
        f["has_default_creds"] = random.choice([0, 1, 1])
        f["has_api_key_pattern"] = random.choice([0, 1, 1])
        f["has_jwt_in_response"] = random.choice([0, 0, 1])
        f["comments_with_info"] = random.choice([0, 1])
        f["error_info_leaks"] = random.randint(0, 2)
        f["status_code"] = 200
        f["is_success"] = 1
        f["response_time_ms"] = random.uniform(20, 300)
        f["body_length"] = random.randint(500, 10000)
        f["body_size_kb"] = f["body_length"] / 1024
        vec = [f.get(col, 0) for col in FEATURE_COLUMNS]
        return vec, 18, [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0]

    def _gen_unauthenticated_access(self) -> Tuple[List[float], int, List[float]]:
        f = self._base_features()
        f["url_length"] = random.randint(20, 120)
        f["path_depth"] = random.randint(1, 5)
        f["is_api_endpoint"] = 1
        f["num_headers"] = random.randint(3, 10)
        f["missing_security_headers"] = random.randint(4, 7)
        f["missing_security_ratio"] = f["missing_security_headers"] / 7
        f["has_unprotected_endpoint"] = random.choice([0, 1, 1])
        f["api_endpoint_no_auth_hint"] = 1
        f["model_list_leak"] = random.choice([0, 1])
        f["provider_name_leak"] = random.choice([0, 1])
        f["has_cors"] = random.choice([0, 1, 1])
        f["cors_wildcard"] = random.choice([0, 1])
        f["auth_bypass_hint"] = random.choice([0, 1, 1])
        f["status_code"] = random.choice([200, 200, 401, 404])
        f["is_success"] = 1 if f["status_code"] == 200 else 0
        f["is_json"] = 1
        f["response_time_ms"] = random.uniform(10, 200)
        f["body_length"] = random.randint(10, 5000)
        f["body_size_kb"] = f["body_length"] / 1024
        vec = [f.get(col, 0) for col in FEATURE_COLUMNS]
        return vec, 19, [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1]

    def save_dataset(self, features: np.ndarray, labels: np.ndarray, multi_labels: np.ndarray, name: str):
        path = os.path.join(self.dataset_dir, f"{name}.npz")
        np.savez_compressed(path, features=features, labels=labels, multi_labels=multi_labels)

    def load_dataset(self, name: str) -> Tuple[np.ndarray, np.ndarray, np.ndarray]:
        path = os.path.join(self.dataset_dir, f"{name}.npz")
        data = np.load(path)
        return data["features"], data["labels"], data["multi_labels"]


def _get_label_index(vuln_type: str) -> int:
    for idx, name in VULN_CATEGORIES.items():
        if name == vuln_type:
            return idx
    return 0


def _build_multi_hot(vuln_types: List[str]) -> List[float]:
    multi = [0.0] * len(VULN_CATEGORIES)
    for vt in vuln_types:
        idx = _get_label_index(vt)
        multi[idx] = 1.0
    if sum(multi) == 0:
        multi[0] = 1.0
    return multi
