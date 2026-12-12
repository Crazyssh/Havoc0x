import os, sys, json, time, threading, psutil, platform
from datetime import datetime, timedelta

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from flask import Flask, render_template, request, jsonify, send_from_directory
from src.scanner.inference import BugHunterAI
from src.features.extractor import VULN_CATEGORIES, SEVERITY_MAP, FEATURE_COLUMNS, NUM_FEATURES
from src.ai.reasoning_engine import ReasoningEngine

app = Flask(__name__, static_folder='static', template_folder='templates')

MODEL_PATHS = {
    'ultimate_best': os.path.join('..', 'checkpoints', 'bug_hunter_ultimate_best.pth'),
    'mega_best': os.path.join('..', 'checkpoints', 'bug_hunter_mega_best.pth'),
    'ultimate1': os.path.join('..', 'checkpoints', 'ultimate1_full_32k.pth'),
    'ultimate2': os.path.join('..', 'checkpoints', 'ultimate2_full_64k.pth'),
    'ultimate3': os.path.join('..', 'checkpoints', 'ultimate3_full_deep.pth'),
    'ultimate4': os.path.join('..', 'checkpoints', 'ultimate4_full_huge.pth'),
    'ultimate5': os.path.join('..', 'checkpoints', 'ultimate5_light_64k.pth'),
    'ultimate6': os.path.join('..', 'checkpoints', 'ultimate6_light_128k.pth'),
    'mega1': os.path.join('..', 'checkpoints', 'mega1_full_32k.pth'),
    'mega2': os.path.join('..', 'checkpoints', 'mega2_full_64k.pth'),
    'mega3': os.path.join('..', 'checkpoints', 'mega3_full_deep.pth'),
    'mega4': os.path.join('..', 'checkpoints', 'mega4_full_huge.pth'),
    'mega5': os.path.join('..', 'checkpoints', 'mega5_light_64k.pth'),
    'mega6': os.path.join('..', 'checkpoints', 'mega6_light_128k.pth'),
    'fast': os.path.join('..', 'checkpoints', 'bug_hunter_fast.pth'),
    'session1': os.path.join('..', 'checkpoints', 'session1.pth'),
    'light': os.path.join('..', 'checkpoints', 'bug_hunter_light.pth'),
}

ai = None
reasoning = ReasoningEngine()
active_model = 'ultimate_best'
scan_history = []
server_stats = {
    'start_time': time.time(),
    'total_scans': 0,
    'total_findings': 0,
    'scans_by_severity': {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0, 'SECURE': 0},
    'scans_by_class': {},
    'avg_scan_time': 0,
    'scan_times': [],
    'errors': 0,
    'uptime': 0,
}

for cat in VULN_CATEGORIES.values():
    server_stats['scans_by_class'][cat] = 0


def load_model(model_name='ultimate_best'):
    global ai, active_model
    path = MODEL_PATHS.get(model_name)
    if not path:
        path = MODEL_PATHS.get('ultimate_best', list(MODEL_PATHS.values())[0])
    try:
        ai = BugHunterAI(model_path=path, model_type='full')
        active_model = model_name
        return True, f"Model {model_name} loaded"
    except Exception as e:
        try:
            ai = BugHunterAI(model_type='full')
            active_model = 'untrained'
            return False, f"Model load failed ({e}), using untrained"
        except:
            return False, str(e)


@app.route('/')
def index():
    return render_template('index.html')


@app.route('/admin')
def admin():
    return render_template('admin.html')


@app.route('/api/scan', methods=['POST'])
def scan():
    data = request.json
    url = data.get('url', '')
    scan_type = data.get('type', 'quick')
    
    if not url:
        return jsonify({'error': 'URL required'}), 400
    if not url.startswith(('http://', 'https://')):
        url = 'https://' + url
    
    try:
        start = time.time()
        if scan_type == 'quick':
            result = ai.quick_scan(url)
        else:
            result = ai.analyze_url(url)
        elapsed = time.time() - start
        
        result['scan_time'] = round(elapsed, 2)
        result['timestamp'] = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        
        sev = result.get('severity_label', 'UNKNOWN')
        pred = result.get('primary_finding', result.get('predicted_class', 'unknown'))
        
        server_stats['total_scans'] += 1
        server_stats['scans_by_severity'][sev] = server_stats['scans_by_severity'].get(sev, 0) + 1
        server_stats['scans_by_class'][pred] = server_stats['scans_by_class'].get(pred, 0) + 1
        server_stats['scan_times'].append(elapsed)
        server_stats['avg_scan_time'] = sum(server_stats['scan_times'][-100:]) / len(server_stats['scan_times'][-100:])
        
        findings_count = len(result.get('top_vulnerabilities', []))
        server_stats['total_findings'] += findings_count
        
        scan_history.insert(0, {
            'id': len(scan_history),
            'url': url,
            'type': scan_type,
            'result': result,
            'time': result['scan_time'],
            'timestamp': result['timestamp'],
            'severity': sev,
            'finding': pred,
        })
        
        if len(scan_history) > 500:
            scan_history.pop()
        
        return jsonify(result)
    except Exception as e:
        server_stats['errors'] += 1
        return jsonify({'error': str(e)}), 500


@app.route('/api/target-scan', methods=['POST'])
def target_scan():
    data = request.json
    url = data.get('url', '')
    max_pages = data.get('max_pages', 10)
    
    if not url:
        return jsonify({'error': 'URL required'}), 400
    if not url.startswith(('http://', 'https://')):
        url = 'https://' + url
    
    try:
        start = time.time()
        findings = ai.analyze_target(url, max_pages=max_pages)
        elapsed = time.time() - start
        
        report = ai.generate_report(findings)
        
        summary = {
            'critical': sum(1 for f in findings if f.get('severity', 0) >= 4),
            'high': sum(1 for f in findings if f.get('severity', 0) == 3),
            'medium': sum(1 for f in findings if f.get('severity', 0) == 2),
            'low': sum(1 for f in findings if f.get('severity', 0) == 1),
            'secure': sum(1 for f in findings if f.get('severity', 0) == 0),
        }
        
        result = {
            'target': url, 'findings': findings, 'report': report,
            'total_findings': len(findings), 'scan_time': round(elapsed, 2),
            'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'), 'summary': summary,
        }
        
        server_stats['total_scans'] += 1
        server_stats['total_findings'] += len(findings)
        for sev_name, count in summary.items():
            server_stats['scans_by_severity'][sev_name.upper()] += count
        for f in findings:
            pred = f.get('predicted_class', 'unknown')
            server_stats['scans_by_class'][pred] = server_stats['scans_by_class'].get(pred, 0) + 1
        server_stats['scan_times'].append(elapsed)
        server_stats['avg_scan_time'] = sum(server_stats['scan_times'][-100:]) / len(server_stats['scan_times'][-100:])
        
        scan_history.insert(0, {
            'id': len(scan_history), 'url': url, 'type': 'target',
            'result': result, 'time': round(elapsed, 2),
            'timestamp': result['timestamp'], 'severity': 'MIXED',
            'finding': f'{len(findings)} findings',
        })
        
        return jsonify(result)
    except Exception as e:
        server_stats['errors'] += 1
        return jsonify({'error': str(e)}), 500


@app.route('/api/history')
def history():
    return jsonify(scan_history[:100])


@app.route('/api/stats')
def stats():
    uptime = time.time() - server_stats['start_time']
    hours = int(uptime // 3600)
    minutes = int((uptime % 3600) // 60)
    seconds = int(uptime % 60)
    
    process = psutil.Process(os.getpid())
    mem = process.memory_info()
    
    return jsonify({
        'server': {
            'uptime': f'{hours}h {minutes}m {seconds}s',
            'uptime_seconds': uptime,
            'python_version': platform.python_version(),
            'platform': platform.platform(),
            'cpu_count': psutil.cpu_count(),
            'cpu_percent': psutil.cpu_percent(),
            'memory_used_mb': round(mem.rss / 1024 / 1024, 1),
            'memory_total_mb': round(psutil.virtual_memory().total / 1024 / 1024, 0),
            'memory_percent': psutil.virtual_memory().percent,
            'pid': os.getpid(),
        },
        'scans': {
            'total': server_stats['total_scans'],
            'total_findings': server_stats['total_findings'],
            'avg_time': round(server_stats['avg_scan_time'], 2),
            'errors': server_stats['errors'],
            'by_severity': server_stats['scans_by_severity'],
            'by_class': {k: v for k, v in sorted(server_stats['scans_by_class'].items(), key=lambda x: -x[1]) if v > 0},
        },
    })


@app.route('/api/model-info')
def model_info():
    import torch
    
    checkpoints = []
    ckpt_dir = os.path.join('..', 'checkpoints')
    if os.path.exists(ckpt_dir):
        for f in os.listdir(ckpt_dir):
            if f.endswith('.pth'):
                path = os.path.join(ckpt_dir, f)
                size_kb = os.path.getsize(path) / 1024
                checkpoints.append({'name': f, 'size_kb': round(size_kb, 1), 'path': path})
    
    return jsonify({
        'active_model': active_model,
        'model_loaded': ai is not None,
        'available_models': list(MODEL_PATHS.keys()),
        'checkpoints': checkpoints,
        'pytorch_version': torch.__version__,
        'cuda_available': torch.cuda.is_available(),
        'gpu_name': torch.cuda.get_device_name(0) if torch.cuda.is_available() else 'N/A',
        'vulnerability_classes': {int(k): v for k, v in VULN_CATEGORIES.items()},
        'total_classes': len(VULN_CATEGORIES),
        'total_features': NUM_FEATURES,
        'feature_columns': FEATURE_COLUMNS,
        'severity_map': {v: SEVERITY_MAP.get(v, 0) for v in VULN_CATEGORIES.values()},
    })


@app.route('/api/model/switch', methods=['POST'])
def switch_model():
    data = request.json
    model_name = data.get('model', 'mega_best')
    success, msg = load_model(model_name)
    return jsonify({'success': success, 'message': msg, 'active_model': active_model})


@app.route('/api/scan/<int:scan_id>')
def get_scan(scan_id):
    for s in scan_history:
        if s['id'] == scan_id:
            return jsonify(s)
    return jsonify({'error': 'Not found'}), 404


@app.route('/api/scan/delete', methods=['POST'])
def delete_scan():
    data = request.json
    scan_id = data.get('id')
    global scan_history
    scan_history = [s for s in scan_history if s['id'] != scan_id]
    return jsonify({'success': True})


@app.route('/api/history/clear', methods=['POST'])
def clear_history():
    global scan_history
    scan_history = []
    server_stats['total_scans'] = 0
    server_stats['total_findings'] = 0
    server_stats['scans_by_severity'] = {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0, 'SECURE': 0}
    for k in server_stats['scans_by_class']:
        server_stats['scans_by_class'][k] = 0
    server_stats['scan_times'] = []
    server_stats['errors'] = 0
    return jsonify({'success': True})


@app.route('/api/deep-analyze', methods=['POST'])
def deep_analyze():
    data = request.json
    url = data.get('url', '')
    
    if not url:
        return jsonify({'error': 'URL required'}), 400
    if not url.startswith(('http://', 'https://')):
        url = 'https://' + url
    
    try:
        start = time.time()
        
        # First do ML scan
        ml_result = ai.analyze_url(url)
        
        # Then do AI reasoning
        headers = {}
        body = ''
        status_code = 0
        try:
            import requests
            resp = requests.get(url, timeout=15, headers={'User-Agent': 'Mozilla/5.0'})
            headers = dict(resp.headers)
            body = resp.text[:100000]
            status_code = resp.status_code
        except:
            pass
        
        reasoning_result = reasoning.deep_analyze(
            url=url, headers=headers, body=body, status_code=status_code,
            scan_results=[ml_result]
        )
        
        elapsed = time.time() - start
        
        combined = {
            'url': url,
            'ml_result': ml_result,
            'ai_result': reasoning_result,
            'threat_score': reasoning_result['threat_score'],
            'threat_level': reasoning_result['threat_level'],
            'total_time': round(elapsed, 2),
            'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            'report': reasoning.generate_report(reasoning_result),
        }
        
        server_stats['total_scans'] += 1
        server_stats['scan_times'].append(elapsed)
        server_stats['avg_scan_time'] = sum(server_stats['scan_times'][-100:]) / len(server_stats['scan_times'][-100:])
        
        scan_history.insert(0, {
            'id': len(scan_history), 'url': url, 'type': 'deep',
            'result': combined, 'time': round(elapsed, 2),
            'timestamp': combined['timestamp'],
            'severity': reasoning_result['threat_level'],
            'finding': f"Threat: {reasoning_result['threat_score']*100:.0f}%",
        })
        
        return jsonify(combined)
    except Exception as e:
        server_stats['errors'] += 1
        import traceback
        return jsonify({'error': str(e), 'trace': traceback.format_exc()}), 500


if __name__ == '__main__':
    load_model()
    app.run(host='0.0.0.0', port=5000, debug=False)
