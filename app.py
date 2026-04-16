from flask import Flask, render_template, request, jsonify, send_from_directory, redirect, url_for, session
from werkzeug.utils import secure_filename
from werkzeug.security import generate_password_hash, check_password_hash
import os
import json
import traceback
from datetime import datetime
from functools import wraps

# Import forensic modules
from forensic_modules.image_forensics.hash_analysis import HashAnalyzer
from forensic_modules.image_forensics.metadata_extractor import MetadataExtractor
from forensic_modules.image_forensics.ela_analysis import ELAAnalyzer
from forensic_modules.image_forensics.jpeg_analysis import JPEGAnalyzer
from forensic_modules.image_forensics.noise_analysis import NoiseAnalyzer
from forensic_modules.image_forensics.cnn_tamper_detection import CNNTamperDetector
from forensic_modules.deepfake_forensics.deepfake_detection import DeepfakeDetector

from forensic_modules.email_forensics.header_analysis import EmailHeaderAnalyzer
from forensic_modules.email_forensics.phishing_detection import PhishingDetector

from forensic_modules.browser_forensics.history_analysis import BrowserHistoryAnalyzer
from forensic_modules.browser_forensics.cookie_analysis import BrowserCookieAnalyzer
from forensic_modules.browser_forensics.download_analysis import BrowserDownloadAnalyzer

from report_generator.forensic_report import ForensicReportGenerator

from config import Config

app = Flask(__name__)
app.config.from_object(Config)

if not app.config.get('SECRET_KEY'):
    raise RuntimeError('SECRET_KEY must be set when running outside development mode.')

# Ensure upload and report directories exist
os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)
os.makedirs('static/reports', exist_ok=True)

def get_users_db_path():
    """Return configured users database path."""
    return app.config.get('USERS_DB_PATH', 'users.json')

def load_users():
    """Load users from JSON file."""
    users_path = get_users_db_path()
    if not os.path.exists(users_path):
        return {}
    try:
        with open(users_path, 'r', encoding='utf-8') as f:
            data = json.load(f)
            return data if isinstance(data, dict) else {}
    except (json.JSONDecodeError, OSError):
        return {}

def save_users(users):
    """Persist users to JSON file."""
    users_path = get_users_db_path()
    with open(users_path, 'w', encoding='utf-8') as f:
        json.dump(users, f, indent=2)

def ensure_default_user():
    """Ensure default admin account exists in user store."""
    if not app.config.get('AUTO_CREATE_DEFAULT_USER'):
        return

    users = load_users()
    default_username = app.config.get('LOGIN_USERNAME')
    default_password = app.config.get('LOGIN_PASSWORD')
    if default_username and default_username not in users:
        users[default_username] = {
            'password_hash': generate_password_hash(default_password)
        }
        save_users(users)

ensure_default_user()

def is_authenticated():
    """Check whether current session is authenticated."""
    return bool(session.get('authenticated'))

def login_required(view_func):
    """Require login for page routes and JSON APIs."""
    @wraps(view_func)
    def wrapped_view(*args, **kwargs):
        if is_authenticated():
            return view_func(*args, **kwargs)

        if request.path.startswith('/analyze') or request.path.startswith('/generate_report'):
            return jsonify({'error': 'Authentication required. Please login first.'}), 401
        if request.path.startswith('/download_report'):
            return redirect(url_for('login'))
        return redirect(url_for('login'))
    return wrapped_view

def allowed_file(filename, file_type):
    """Check if file extension is allowed"""
    allowed_extensions = app.config.get('ALLOWED_EXTENSIONS', {})
    if file_type == 'deepfake':
        file_type = 'images'
    if file_type not in allowed_extensions:
        return False
    if file_type == 'browser' and '.' not in filename:
        # Allow extensionless browser database files like Chromium "History".
        return True
    return '.' in filename and \
           filename.rsplit('.', 1)[1].lower() in allowed_extensions[file_type]

def safe_float(value, default=0.0):
    """Safely convert value to float, return default if conversion fails"""
    if value is None:
        return default
    if isinstance(value, (int, float)):
        if isinstance(value, float) and (value != value):  # Check for NaN
            return default
        return float(value)
    if isinstance(value, str):
        try:
            result = float(value)
            if result != result:  # Check for NaN
                return default
            return result
        except (ValueError, TypeError):
            return default
    return default

def resolve_cnn_model_path():
    """Resolve CNN model path from config with sensible fallbacks."""
    configured = app.config.get('CNN_MODEL_PATH')
    if configured and os.path.exists(configured):
        return configured

    candidate_dirs = ['models', 'model']
    candidate_files = [
        'tampering_model.keras',
        'casia_ela_mobilenetv2_model.keras',
        'tamper_detection_model.keras',
        'tamper_detection_model.h5'
    ]

    for directory in candidate_dirs:
        for filename in candidate_files:
            path = os.path.join(directory, filename)
            if os.path.exists(path):
                return path

    for directory in candidate_dirs:
        if os.path.isdir(directory):
            for name in os.listdir(directory):
                lower_name = name.lower()
                if lower_name.endswith('.keras') or lower_name.endswith('.h5'):
                    return os.path.join(directory, name)

    return configured

def resolve_deepfake_model_path():
    """Resolve deepfake model path from config with sensible fallbacks."""
    configured = app.config.get('DEEPFAKE_MODEL_PATH')
    if configured and os.path.exists(configured):
        return configured

    candidate_dirs = ['models', 'model']
    candidate_files = [
        'deepfake_best_v2.keras',
        'deepfake_best_fixed.keras',
        'deepfake_detector.keras',
        'deepfake_model.keras',
        'deepfake_model.h5',
        'deepfake_detector.h5'
    ]

    for directory in candidate_dirs:
        for filename in candidate_files:
            path = os.path.join(directory, filename)
            if os.path.exists(path):
                return path

    for directory in candidate_dirs:
        if os.path.isdir(directory):
            for name in os.listdir(directory):
                lower_name = name.lower()
                if ('deepfake' in lower_name) and (lower_name.endswith('.keras') or lower_name.endswith('.h5')):
                    return os.path.join(directory, name)

    return configured

def interpret_overall_score(score):
    """Interpret overall risk score"""
    score = safe_float(score, 0.0)
    if score < 0.3:
        return "Low risk - Evidence appears authentic"
    elif score < 0.6:
        return "Moderate risk - Some indicators present, further investigation recommended"
    else:
        return "High risk - Multiple tampering indicators detected"

@app.route('/')
@login_required
def index():
    """Redirect to the image forensics dashboard."""
    return redirect(url_for('image_forensics_page'))

@app.route('/image-forensics')
@login_required
def image_forensics_page():
    """Render image forensics module page."""
    return render_template('image_forensics.html', active_page='image')

@app.route('/email-forensics')
@login_required
def email_forensics_page():
    """Render email forensics module page."""
    return render_template('email_forensics.html', active_page='email')

@app.route('/deepfake-detection')
@login_required
def deepfake_detection_page():
    """Render deepfake detection module page."""
    return render_template('deepfake_detection.html', active_page='deepfake')

@app.route('/browser-forensics')
@login_required
def browser_forensics_page():
    """Render browser forensics module page."""
    return render_template('browser_forensics.html', active_page='browser')

@app.route('/reports')
@login_required
def reports_page():
    """Render generated reports page."""
    reports_dir = os.path.join('static', 'reports')
    report_files = []
    try:
        if os.path.isdir(reports_dir):
            for name in os.listdir(reports_dir):
                path = os.path.join(reports_dir, name)
                if os.path.isfile(path):
                    report_files.append({
                        'name': name,
                        'modified': datetime.fromtimestamp(os.path.getmtime(path)).strftime('%Y-%m-%d %H:%M:%S')
                    })
    except OSError:
        report_files = []

    report_files.sort(key=lambda item: item['modified'], reverse=True)
    return render_template('reports.html', active_page='reports', reports=report_files)

@app.route('/login', methods=['GET', 'POST'])
def login():
    """Simple session-based login."""
    if is_authenticated():
        return redirect(url_for('index'))

    error = None
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        users = load_users()
        user_record = users.get(username, {})
        password_hash = user_record.get('password_hash')

        if password_hash and check_password_hash(password_hash, password):
            session['authenticated'] = True
            session['username'] = username
            return redirect(url_for('index'))
        error = 'Invalid username or password'

    return render_template('login.html', error=error)

@app.route('/signup', methods=['GET', 'POST'])
def signup():
    """Create a new account."""
    if is_authenticated():
        return redirect(url_for('index'))

    error = None
    success = None
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        confirm_password = request.form.get('confirm_password', '')

        if len(username) < 3:
            error = 'Username must be at least 3 characters'
        elif len(password) < 6:
            error = 'Password must be at least 6 characters'
        elif password != confirm_password:
            error = 'Passwords do not match'
        else:
            users = load_users()
            if username in users:
                error = 'Username already exists'
            else:
                users[username] = {'password_hash': generate_password_hash(password)}
                save_users(users)
                success = 'Account created successfully. Please login.'

    return render_template('signup.html', error=error, success=success)

@app.route('/logout')
def logout():
    """Clear session and redirect to login."""
    session.clear()
    return redirect(url_for('login'))

@app.route('/analyze', methods=['POST'])
@login_required
def analyze():
    """Analyze uploaded file"""
    try:
        if 'file' not in request.files:
            return jsonify({'error': 'No file uploaded'}), 400

        file = request.files['file']

        if file.filename == '':
            return jsonify({'error': 'No file selected'}), 400

        # Determine file type
        analysis_type = (request.form.get('analysis_type') or '').strip().lower()
        has_extension = '.' in file.filename
        file_ext = file.filename.rsplit('.', 1)[1].lower() if has_extension else ''
        filename_lower = file.filename.strip().lower()

        if analysis_type == 'deepfake':
            if file_ext in ['jpg', 'jpeg', 'png', 'webp']:
                file_type = 'deepfake'
            else:
                return jsonify({'error': 'Deepfake module supports only JPG/JPEG/PNG/WEBP'}), 400
        elif file_ext in ['jpg', 'jpeg', 'png', 'webp']:
            file_type = 'images'
        elif file_ext in ['eml', 'msg']:
            file_type = 'emails'
        elif file_ext in ['json', 'txt', 'log', 'csv', 'db', 'sqlite', 'sqlite3'] or filename_lower in ['history']:
            file_type = 'browser'
        else:
            return jsonify({'error': 'Unsupported file type'}), 400

        if not allowed_file(file.filename, file_type):
            return jsonify({'error': 'File type not allowed'}), 400

        # Save file
        filename = secure_filename(file.filename)
        if not filename and filename_lower == 'history':
            filename = 'History'
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        filename = f"{timestamp}_{filename}"
        file_path = os.path.join(app.config['UPLOAD_FOLDER'], filename)
        file.save(file_path)

        # Perform analysis based on file type
        if file_type == 'images':
            results = analyze_image(file_path)
        elif file_type == 'deepfake':
            results = analyze_deepfake(file_path)
        elif file_type == 'emails':
            results = analyze_email(file_path)
        elif file_type == 'browser':
            results = analyze_browser(file_path)

        results['filename'] = filename
        results['file_type'] = file_type
        results['file_info'] = {
            'filename': filename,
            'type': file_type[:-1] if file_type.endswith('s') else file_type
        }

        return jsonify(results)
    except Exception as e:
        print(f'Error in /analyze: {e}')
        traceback.print_exc()
        return jsonify({'error': f'Analysis failed: {str(e)}'}), 500

def analyze_image(file_path):
    """Analyze image for tampering"""
    results = {}
    
    try:
        # Hash analysis
        hash_analyzer = HashAnalyzer(file_path)
        results['hashes'] = hash_analyzer.calculate_hashes()
        
        # Metadata extraction
        metadata_extractor = MetadataExtractor(file_path)
        results['metadata'] = metadata_extractor.extract_all()
        
        # ELA analysis
        ela_analyzer = ELAAnalyzer(file_path)
        results['ela'] = ela_analyzer.run_complete_analysis()
        
        # JPEG analysis
        jpeg_analyzer = JPEGAnalyzer(file_path)
        results['jpeg_analysis'] = jpeg_analyzer.run_complete_analysis()
        
        # Noise analysis
        noise_analyzer = NoiseAnalyzer(file_path)
        results['noise_analysis'] = noise_analyzer.run_complete_analysis()
        
        # CNN-based analysis
        model_path = resolve_cnn_model_path() if app.config.get('USE_CNN_MODEL', True) else None
        cnn_detector = CNNTamperDetector(
            file_path,
            model_path=model_path,
            use_ela=app.config.get('CNN_EXPECTS_ELA', True),
            ela_quality=app.config.get('CNN_ELA_QUALITY', 90)
        )
        results['cnn_analysis'] = cnn_detector.run_analysis()

        # Calculate overall assessment from tampering signals.
        weights = app.config.get('IMAGE_RISK_WEIGHTS', {'cnn': 0.7, 'ela': 0.2})
        weighted_sum = 0.0
        total_weight = 0.0
        contributing_scores = {}

        if 'ela' in results and 'statistics' in results['ela']:
            ela_score = safe_float(results['ela']['statistics'].get('tampering_score', 0))
            if ela_score > 0:
                ela_weight = safe_float(weights.get('ela', 0.3), 0.3)
                weighted_sum += ela_score * ela_weight
                total_weight += ela_weight
                contributing_scores['ela'] = round(ela_score, 4)
        
        if 'cnn_analysis' in results:
            cnn_score = safe_float(
                results['cnn_analysis'].get(
                    'tampering_probability',
                    results['cnn_analysis'].get('heuristic_tampering_score', 0)
                )
            )
            if cnn_score > 0:
                cnn_weight = safe_float(weights.get('cnn', 0.7), 0.7)
                weighted_sum += cnn_score * cnn_weight
                total_weight += cnn_weight
                contributing_scores['cnn'] = round(cnn_score, 4)

        if total_weight > 0:
            overall_risk = weighted_sum / total_weight
            results['overall_assessment'] = {
                'risk_score': round(overall_risk, 2),
                'interpretation': interpret_overall_score(overall_risk),
                'contributing_scores': contributing_scores
            }
        else:
            results['overall_assessment'] = {
                'risk_score': 0.0,
                'interpretation': 'Low risk - Evidence appears authentic',
                'contributing_scores': {}
            }
        
        results['status'] = 'success'
        
    except Exception as e:
        results['error'] = str(e)
        results['status'] = 'error'
        results['overall_assessment'] = {
            'risk_score': 0.0,
            'interpretation': 'Error during analysis'
        }
    
    return results

def analyze_deepfake(file_path):
    """Analyze image using dedicated deepfake pipeline only."""
    results = {}
    try:
        deepfake_model_path = resolve_deepfake_model_path()
        deepfake_detector = DeepfakeDetector(
            file_path,
            model_path=deepfake_model_path,
            output_meaning=app.config.get('DEEPFAKE_OUTPUT_MEANING', 'fake')
        )
        results['deepfake_analysis'] = deepfake_detector.run_analysis()
        results['status'] = 'success'
    except Exception as e:
        results['error'] = str(e)
        results['status'] = 'error'
    return results

def analyze_browser(file_path):
    """Analyze browser export JSON for forensic indicators"""
    results = {}
    try:
        history_analyzer = BrowserHistoryAnalyzer(file_path)
        results['history_analysis'] = history_analyzer.run_complete_analysis()

        cookie_analyzer = BrowserCookieAnalyzer(file_path)
        results['cookie_analysis'] = cookie_analyzer.run_complete_analysis()

        download_analyzer = BrowserDownloadAnalyzer(file_path)
        results['download_analysis'] = download_analyzer.run_complete_analysis()

        # Compute overall risk from sub-scores
        risk_scores = []
        hist_score = safe_float(
            results['history_analysis'].get('suspicious_activity', {}).get('suspicion_score', 0))
        cook_score = safe_float(
            results['cookie_analysis'].get('tracking_analysis', {}).get('suspicion_score', 0))
        dl_score = safe_float(
            results['download_analysis'].get('risky_downloads', {}).get('suspicion_score', 0))

        if hist_score > 0:
            risk_scores.append(hist_score * 1.5)  # history weighted higher
        if cook_score > 0:
            risk_scores.append(cook_score * 0.7)
        if dl_score > 0:
            risk_scores.append(dl_score * 1.8)  # downloads weighted highest

        if risk_scores:
            overall_risk = min(sum(risk_scores) / len(risk_scores), 1.0)
        else:
            overall_risk = 0.0

        results['overall_assessment'] = {
            'risk_score': round(overall_risk, 2),
            'interpretation': interpret_overall_score(overall_risk),
            'contributing_scores': {
                'browsing_history': round(hist_score, 4),
                'tracking_cookies': round(cook_score, 4),
                'downloads': round(dl_score, 4),
            }
        }
        results['status'] = 'success'
    except Exception as e:
        import traceback
        print(f'Error in analyze_browser: {e}')
        print(traceback.format_exc())
        results['error'] = str(e)
        results['status'] = 'error'
        results['overall_assessment'] = {
            'risk_score': 0.0,
            'interpretation': 'Error during analysis'
        }
    return results


def analyze_email(file_path):
    """Analyze email for phishing and spoofing"""
    results = {}
    
    try:
        # Header analysis
        header_analyzer = EmailHeaderAnalyzer(file_path)
        results['header_analysis'] = header_analyzer.run_complete_analysis()
        
        # Phishing detection
        phishing_detector = PhishingDetector(file_path)
        results['phishing_analysis'] = phishing_detector.run_complete_analysis()
        
        results['status'] = 'success'
        
    except Exception as e:
        results['error'] = str(e)
        results['status'] = 'error'
    
    return results

@app.route('/generate_report', methods=['POST'])
@login_required
def generate_report():
    """Generate forensic report"""
    try:
        data = request.json
        filename = data.get('filename')
        file_type = data.get('file_type')
        analysis_results = data.get('results')

        # Backward compatibility for older frontend payloads
        if not filename and data.get('file_path'):
            filename = os.path.basename(data['file_path'])

        if not file_type and data.get('analysis_type'):
            type_map = {'image': 'images', 'email': 'emails', 'deepfake': 'deepfake', 'browser': 'browser'}
            file_type = type_map.get(data['analysis_type'], data['analysis_type'])

        if analysis_results is None and 'analysis_results' in data:
            analysis_results = data['analysis_results']

        if not filename or not file_type or analysis_results is None:
            return jsonify({'error': 'Missing report generation fields'}), 400

        file_path = os.path.join(app.config['UPLOAD_FOLDER'], filename)
        
        # Create report generator
        report_gen = ForensicReportGenerator(case_name=data.get('case_name', 'Forensic Analysis'))
        
        # Generate appropriate report
        if file_type == 'images':
            report_path = report_gen.generate_image_report(file_path, analysis_results)
        elif file_type == 'emails':
            report_path = report_gen.generate_email_report(file_path, analysis_results)
        elif file_type == 'deepfake':
            report_path = report_gen.generate_deepfake_report(file_path, analysis_results)
        elif file_type == 'browser':
            report_path = report_gen.generate_browser_report(file_path, analysis_results)
        else:
            return jsonify({'error': 'Unknown file type'}), 400
        
        # Return the report filename for download
        report_filename = os.path.basename(report_path)
        
        return jsonify({
            'status': 'success',
            'report_path': report_path,
            'report_filename': report_filename,
            'download_url': f'/download_report/{report_filename}'
        })
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/download_report/<filename>')
@login_required
def download_report(filename):
    """Download generated report"""
    try:
        safe_name = secure_filename(filename)
        if not safe_name or safe_name != filename:
            return jsonify({'error': 'Invalid report filename'}), 400

        reports_dir = os.path.join('static', 'reports')
        report_path = os.path.join(reports_dir, safe_name)
        if not os.path.isfile(report_path):
            return jsonify({'error': 'Report not found'}), 404

        return send_from_directory(reports_dir, safe_name, as_attachment=True)
    except Exception as e:
        return jsonify({'error': str(e)}), 404

if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)
