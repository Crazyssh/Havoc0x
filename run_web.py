import os, sys, subprocess

os.chdir(os.path.dirname(os.path.abspath(__file__)))

# Install flask if needed
try:
    import flask
except ImportError:
    print("Installing Flask...")
    subprocess.check_call([sys.executable, '-m', 'pip', 'install', 'flask', '--quiet'])

print("=" * 50)
print("  AI Bug Hunter — Web Interface")
print("=" * 50)
print("  URL: http://localhost:5000")
print("  Press Ctrl+C to stop")
print("=" * 50)

from web.app import app, load_model
load_model()
app.run(host='0.0.0.0', port=5000, debug=False)
