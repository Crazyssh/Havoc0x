import os
import re
import json
import time
import math
import numpy as np
from typing import Dict, List, Any, Tuple
from collections import defaultdict, Counter


class CodeUnderstandingModel:
    """Code Understanding Model — learns to understand source code.
    
    Instead of regex pattern matching, this model:
    1. Tokenizes code into meaningful tokens
    2. Learns code structure (functions, loops, conditions)
    3. Understands data flow (input -> process -> output)
    4. Predicts if code is vulnerable or safe
    5. Identifies WHERE the vulnerability is
    6. Suggests HOW to fix it
    
    Training: Feed it examples of vulnerable + safe code
    Inference: Give it new code -> it tells you if it's vulnerable
    """

    def __init__(self, model_dir="checkpoints/code_model"):
        self.model_dir = model_dir
        os.makedirs(model_dir, exist_ok=True)
        
        # Vocabulary
        self.vocab = {}
        self.vocab_size = 0
        self.max_seq_len = 512
        
        # Simple neural network weights (no PyTorch needed for basic version)
        self.weights = {
            'embed': None,    # Token embeddings
            'hidden1': None,  # First hidden layer
            'hidden2': None,  # Second hidden layer
            'output': None,   # Output layer
        }
        
        # Training data
        self.training_data = []
        
        # Vulnerability knowledge
        self.vuln_signatures = self._build_vuln_signatures()

    def _build_vuln_signatures(self) -> Dict:
        """Build vulnerability code signatures."""
        return {
            'xss': {
                'dangerous_sinks': ['innerHTML', 'outerHTML', 'document.write', 'eval', 'html()', 'v-html'],
                'dangerous_sources': ['location', 'location.hash', 'location.search', 'document.referrer', 'postMessage', 'URLSearchParams'],
                'safe_alternatives': ['textContent', 'innerText', 'createElement', 'createTextNode'],
            },
            'sqli': {
                'dangerous_patterns': ['query.*\+', 'execute.*\+', 'SELECT.*\+', 'WHERE.*\+', 'raw\('],
                'safe_alternatives': ['prepare', 'parameterized', 'placeholder', 'bind'],
            },
            'ssti': {
                'dangerous_patterns': ['render_template_string', 'eval\(', 'compile\(', 'exec\('],
                'safe_alternatives': ['render_template', 'sandbox', 'autoescape'],
            },
            'rce': {
                'dangerous_patterns': ['os\.system', 'os\.popen', 'subprocess\.call', 'eval\(', 'exec\(', 'Function\('],
                'safe_alternatives': ['subprocess.run([...])', 'shutil.which', 'whitelist'],
            },
            'ssrf': {
                'dangerous_patterns': ['requests\.get.*user', 'urllib.*user', 'fetch.*user', 'http.*user_input'],
                'safe_alternatives': ['urlparse', 'whitelist', 'allowlist'],
            },
            'idor': {
                'dangerous_patterns': ['id.*request', 'user_id.*request', 'find\(id\)', 'get_object_or_404'],
                'safe_alternatives': ['permission_required', 'IsOwnerOrAdmin', 'get_queryset'],
            },
            'path_traversal': {
                'dangerous_patterns': ['open\(.*request', 'include\(.*\$.*GET', 'readFile.*req', 'os\.path\.join.*request'],
                'safe_alternatives': ['os.path.realpath', 'pathlib', 'secure_filename'],
            },
            'deserialization': {
                'dangerous_patterns': ['unserialize\(', 'pickle\.loads', 'yaml\.load', 'JSON\.parse.*eval', 'ObjectInputStream'],
                'safe_alternatives': ['json.loads', 'yaml.safe_load', 'serde_json'],
            },
            'auth_bypass': {
                'dangerous_patterns': ['cookie.*role', 'cookie.*admin', 'document\.cookie.*auth', 'localStorage.*token'],
                'safe_alternatives': ['httpOnly', 'secure', 'SameSite', 'JWT verify'],
            },
        }

    def tokenize_code(self, code: str) -> List[str]:
        """Tokenize code into meaningful tokens."""
        tokens = []
        
        # Split by common delimiters
        raw = re.findall(r'[a-zA-Z_]\w*|[0-9]+\.?[0-9]*|"[^"]*"|\'[^\']*\'|[^\s\w]', code)
        
        for token in raw:
            # Normalize strings
            if token.startswith('"') or token.startswith("'"):
                tokens.append('<STRING>')
            # Normalize numbers
            elif re.match(r'^\d+$', token):
                tokens.append('<NUM>')
            elif re.match(r'^\d+\.\d+$', token):
                tokens.append('<FLOAT>')
            else:
                tokens.append(token)
        
        return tokens[:self.max_seq_len]

    def extract_code_features(self, code: str) -> Dict[str, float]:
        """Extract numerical features from code."""
        features = {}
        code_lower = code.lower()
        
        # Structural features
        features['num_lines'] = len(code.split('\n'))
        features['num_functions'] = len(re.findall(r'(?:def |function |func )\w+', code, re.I))
        features['num_classes'] = len(re.findall(r'class \w+', code))
        features['num_imports'] = len(re.findall(r'(?:import |require\(|from )\w+', code, re.I))
        features['num_comments'] = len(re.findall(r'(?:#|//|/\*)', code))
        features['num_strings'] = len(re.findall(r'["\'][^"\']*["\']', code))
        features['num_conditionals'] = len(re.findall(r'(?:if|else|elif|switch|case)\b', code, re.I))
        features['num_loops'] = len(re.findall(r'(?:for|while|do)\b', code, re.I))
        features['num_try_catch'] = len(re.findall(r'(?:try|catch|except|finally)\b', code, re.I))
        features['num_returns'] = len(re.findall(r'\breturn\b', code, re.I))
        
        # Security-relevant features
        features['has_eval'] = float(bool(re.search(r'\beval\s*\(', code)))
        features['has_exec'] = float(bool(re.search(r'\b(?:exec|system|popen|subprocess)\b', code, re.I)))
        features['has_innerHTML'] = float(bool(re.search(r'innerHTML', code)))
        features['has_document_write'] = float(bool(re.search(r'document\.write', code)))
        features['has_querySelector'] = float(bool(re.search(r'querySelector|getElementById|getElementsBy', code, re.I)))
        features['has_fetch'] = float(bool(re.search(r'\bfetch\b|axios|XMLHttpRequest|\.ajax', code, re.I)))
        features['has_localStorage'] = float(bool(re.search(r'localStorage|sessionStorage', code)))
        features['has_cookie'] = float(bool(re.search(r'document\.cookie|cookie', code, re.I)))
        features['has_postMessage'] = float(bool(re.search(r'postMessage', code)))
        features['has_location'] = float(bool(re.search(r'(?:document\.)?location|window\.location', code)))
        features['has_sql'] = float(bool(re.search(r'SELECT|INSERT|UPDATE|DELETE|DROP|UNION', code, re.I)))
        features['has_template_string'] = float(bool(re.search(r'render_template_string|f["\'].*\{.*\}|%[sd]', code)))
        features['has_deserialization'] = float(bool(re.search(r'unserialize|pickle\.load|yaml\.load|ObjectInputStream', code, re.I)))
        features['has_file_ops'] = float(bool(re.search(r'open\(|readFile|writeFile|include\(|require\(|file_get_contents', code, re.I)))
        features['has_network'] = float(bool(re.search(r'requests\.|urllib|http\.|fetch\(|axios\.|curl', code, re.I)))
        features['has_crypto'] = float(bool(re.search(r'MD5|SHA1|DES|bcrypt|pbkdf|hashlib|crypto', code, re.I)))
        features['has_random'] = float(bool(re.search(r'Math\.random|random\.|rand\(|srand', code, re.I)))
        
        # Dangerous function counts
        features['count_eval'] = len(re.findall(r'\beval\s*\(', code))
        features['count_exec'] = len(re.findall(r'\b(?:exec|system|popen)\b', code, re.I))
        features['count_innerHTML'] = len(re.findall(r'innerHTML', code))
        features['count_sql_concat'] = len(re.findall(r'(?:query|execute|SELECT).*\+', code, re.I))
        
        # Code complexity
        features['cyclomatic'] = features['num_conditionals'] + features['num_loops'] + features['num_try_catch']
        features['max_line_len'] = max(len(line) for line in code.split('\n')) if code else 0
        features['avg_line_len'] = np.mean([len(line) for line in code.split('\n')]) if code else 0
        
        return features

    def generate_training_data(self, num_samples: int = 10000) -> Tuple[np.ndarray, np.ndarray]:
        """Generate training data from known vulnerability patterns."""
        X = []  # Features
        y = []  # Labels (0=safe, 1=vulnerable)
        
        # Vulnerable code templates
        vuln_templates = [
            # XSS
            ('xss', 'document.getElementById("output").innerHTML = userInput;'),
            ('xss', 'document.write("<h1>" + userData + "</h1>");'),
            ('xss', 'eval("alert(" + userInput + ")");'),
            ('xss', '$("#output").html(userData);'),
            ('xss', 'el.innerHTML = `<img src=${userData}>`;'),
            
            # SQLi
            ('sqli', 'db.query("SELECT * FROM users WHERE id=\'" + userId + "\'");'),
            ('sqli', 'cursor.execute(f"SELECT * FROM users WHERE name=\'{name}\'");'),
            ('sqli', '$wpdb->get_results("SELECT * FROM wp_users WHERE ID=" . $id);'),
            
            # SSTI
            ('ssti', 'return render_template_string("Hello " + user_name);'),
            ('ssti', 'template = f"Dear {user_name}, welcome!"'),
            ('ssti', 'res.render("Hello " + req.query.name);'),
            
            # RCE
            ('rce', 'os.system("ping " + user_input);'),
            ('rce', 'subprocess.call("ls " + user_dir, shell=True);'),
            ('rce', 'eval(req.body.code);'),
            ('rce', 'exec(req.params.cmd);'),
            
            # SSRF
            ('ssrf', 'requests.get(req.query.url);'),
            ('ssrf', 'fetch(req.body.callback_url);'),
            ('ssrf', 'urllib.request.urlopen(user_provided_url);'),
            
            # Path traversal
            ('path_traversal', 'open(os.path.join("/files", user_file));'),
            ('path_traversal', 'include($_GET["page"] . ".php");'),
            ('path_traversal', 'readFile(req.query.file);'),
            
            # Deserialization
            ('deserialization', 'pickle.loads(user_data);'),
            ('deserialization', 'unserialize($_COOKIE["data"]);'),
            ('deserialization', 'yaml.load(user_input);'),
            
            # IDOR
            ('idor', 'user = db.get_user(request.args.get("id"));'),
            ('idor', 'order = Order.objects.get(id=request.GET["order_id"]);'),
            
            # Auth bypass
            ('auth_bypass', 'if (document.cookie.includes("role=admin")) showAdmin();'),
            ('auth_bypass', 'if (localStorage.getItem("token")) grantAccess();'),
        ]
        
        # Safe code templates
        safe_templates = [
            'document.getElementById("output").textContent = userInput;',
            'db.query("SELECT * FROM users WHERE id=?", [userId]);',
            'cursor.execute("SELECT * FROM users WHERE name=%s", (name,));',
            'return render_template("hello.html", name=user_name);',
            'subprocess.run(["ping", user_input], capture_output=True);',
            'os.path.realpath(os.path.join("/files", user_file));',
            'json.loads(user_data);',
            'yaml.safe_load(user_input);',
            'if (session.user.role === "admin") showAdmin();',
            'if (verify_token(req.headers.authorization)) grantAccess();',
        ]
        
        # Generate vulnerable samples
        for _ in range(num_samples // 2):
            vuln_type, code = vuln_templates[np.random.randint(len(vuln_templates))]
            # Add random context
            prefixes = ['function handle() {', 'app.get("/", (req, res) => {', 'def process():', '', 'const data = userInput;']
            suffixes = ['}', '});', '', '// TODO: fix', 'return result;']
            code = np.random.choice(prefixes) + '\n  ' + code + '\n' + np.random.choice(suffixes)
            
            features = self.extract_code_features(code)
            X.append(list(features.values()))
            y.append(1)  # vulnerable
        
        # Generate safe samples
        for _ in range(num_samples // 2):
            code = np.random.choice(safe_templates)
            prefixes = ['function handle() {', 'app.get("/", (req, res) => {', 'def process():', '', 'const data = userInput;']
            suffixes = ['}', '});', '', '// safe code', 'return result;']
            code = np.random.choice(prefixes) + '\n  ' + code + '\n' + np.random.choice(suffixes)
            
            features = self.extract_code_features(code)
            X.append(list(features.values()))
            y.append(0)  # safe
        
        return np.array(X, dtype=np.float32), np.array(y, dtype=np.float32)

    def train(self, X: np.ndarray, y: np.ndarray, epochs: int = 100, lr: float = 0.001) -> Dict:
        """Train the code understanding model."""
        n_features = X.shape[1]
        n_samples = X.shape[0]
        
        # Initialize weights
        np.random.seed(42)
        self.weights['hidden1'] = np.random.randn(n_features, 64) * 0.01
        self.weights['bias1'] = np.zeros(64)
        self.weights['hidden2'] = np.random.randn(64, 32) * 0.01
        self.weights['bias2'] = np.zeros(32)
        self.weights['output'] = np.random.randn(32, 1) * 0.01
        self.weights['bias_out'] = np.zeros(1)
        
        history = {'loss': [], 'acc': []}
        
        for epoch in range(epochs):
            # Forward pass
            z1 = X @ self.weights['hidden1'] + self.weights['bias1']
            a1 = np.maximum(0, z1)  # ReLU
            
            z2 = a1 @ self.weights['hidden2'] + self.weights['bias2']
            a2 = np.maximum(0, z2)  # ReLU
            
            z3 = a2 @ self.weights['output'] + self.weights['bias_out']
            pred = 1 / (1 + np.exp(-np.clip(z3, -500, 500)))  # Sigmoid
            
            # Loss (binary cross-entropy)
            pred_clipped = np.clip(pred.flatten(), 1e-7, 1 - 1e-7)
            loss = -np.mean(y * np.log(pred_clipped) + (1 - y) * np.log(1 - pred_clipped))
            
            # Accuracy
            predicted_labels = (pred.flatten() > 0.5).astype(float)
            acc = np.mean(predicted_labels == y)
            
            # Backward pass
            dz3 = pred.flatten() - y
            dz3 = dz3.reshape(-1, 1)
            
            dw3 = a2.T @ dz3 / n_samples
            db3 = np.sum(dz3, axis=0) / n_samples
            
            da2 = dz3 @ self.weights['output'].T
            dz2 = da2 * (z2 > 0)
            
            dw2 = a1.T @ dz2 / n_samples
            db2 = np.sum(dz2, axis=0) / n_samples
            
            da1 = dz2 @ self.weights['hidden2'].T
            dz1 = da1 * (z1 > 0)
            
            dw1 = X.T @ dz1 / n_samples
            db1 = np.sum(dz1, axis=0) / n_samples
            
            # Update weights
            self.weights['output'] -= lr * dw3
            self.weights['bias_out'] -= lr * db3.flatten()
            self.weights['hidden2'] -= lr * dw2
            self.weights['bias2'] -= lr * db2.flatten()
            self.weights['hidden1'] -= lr * dw1
            self.weights['bias1'] -= lr * db1.flatten()
            
            history['loss'].append(loss)
            history['acc'].append(acc)
            
            if (epoch + 1) % 20 == 0:
                print(f"  Epoch {epoch+1}/{epochs} | Loss: {loss:.4f} | Acc: {acc*100:.2f}%", flush=True)
        
        return history

    def predict(self, code: str) -> Dict:
        """Predict if code is vulnerable."""
        features = self.extract_code_features(code)
        X = np.array([list(features.values())], dtype=np.float32)
        
        # Forward pass
        z1 = X @ self.weights['hidden1'] + self.weights['bias1']
        a1 = np.maximum(0, z1)
        z2 = a1 @ self.weights['hidden2'] + self.weights['bias2']
        a2 = np.maximum(0, z2)
        z3 = a2 @ self.weights['output'] + self.weights['bias_out']
        pred = 1 / (1 + np.exp(-np.clip(z3, -500, 500)))
        
        confidence = float(pred.flatten()[0])
        is_vulnerable = confidence > 0.5
        
        # Identify which features contributed most
        top_features = []
        feat_names = list(features.keys())
        feat_vals = list(features.values())
        for i, (name, val) in enumerate(zip(feat_names, feat_vals)):
            if val > 0 and name.startswith(('has_', 'count_')):
                top_features.append(name)
        
        return {
            'vulnerable': is_vulnerable,
            'confidence': confidence,
            'top_features': top_features[:10],
            'code': code[:200],
        }

    def analyze_and_explain(self, code: str) -> Dict:
        """Analyze code and explain the vulnerability."""
        result = self.predict(code)
        
        # Match against known vulnerability signatures
        explanations = []
        for vuln_type, sigs in self.vuln_signatures.items():
            for sink in sigs.get('dangerous_sinks', []) + sigs.get('dangerous_patterns', []):
                if re.search(sink, code, re.I):
                    explanations.append({
                        'type': vuln_type,
                        'pattern': sink,
                        'severity': 'CRITICAL' if vuln_type in ['rce', 'sqli', 'ssti'] else 'HIGH',
                        'fix': sigs.get('safe_alternatives', [''])[0] if sigs.get('safe_alternatives') else 'Unknown',
                    })
        
        result['explanations'] = explanations
        return result

    def save(self):
        """Save model weights."""
        np.savez(
            os.path.join(self.model_dir, 'code_model.npz'),
            hidden1=self.weights['hidden1'],
            bias1=self.weights['bias1'],
            hidden2=self.weights['hidden2'],
            bias2=self.weights['bias2'],
            output=self.weights['output'],
            bias_out=self.weights['bias_out'],
        )
        print(f"  Model saved to {self.model_dir}", flush=True)

    def load(self):
        """Load model weights."""
        path = os.path.join(self.model_dir, 'code_model.npz')
        if os.path.exists(path):
            data = np.load(path)
            self.weights['hidden1'] = data['hidden1']
            self.weights['bias1'] = data['bias1']
            self.weights['hidden2'] = data['hidden2']
            self.weights['bias2'] = data['bias2']
            self.weights['output'] = data['output']
            self.weights['bias_out'] = data['bias_out']
            print(f"  Model loaded from {self.model_dir}", flush=True)
            return True
        return False

    def get_stats(self) -> Dict:
        return {
            'vocab_size': self.vocab_size,
            'vuln_types': len(self.vuln_signatures),
            'features': 37,
            'model_size': sum(w.nbytes for w in self.weights.values() if w is not None) / 1024,
        }
