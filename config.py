"""
Configuration file for Forensic Analysis System
"""
import os
import secrets

class Config:
    ENVIRONMENT = (os.environ.get('APP_ENV') or os.environ.get('FLASK_ENV') or 'development').lower()
    IS_DEVELOPMENT = ENVIRONMENT == 'development'

    # Application Settings
    SECRET_KEY = os.environ.get('SECRET_KEY') or (secrets.token_hex(32) if IS_DEVELOPMENT else None)
    LOGIN_USERNAME = os.environ.get('LOGIN_USERNAME')
    LOGIN_PASSWORD = os.environ.get('LOGIN_PASSWORD')
    AUTO_CREATE_DEFAULT_USER = IS_DEVELOPMENT and bool(LOGIN_USERNAME and LOGIN_PASSWORD)
    USERS_DB_PATH = os.environ.get('USERS_DB_PATH') or 'users.json'
    
    # Upload Settings
    UPLOAD_FOLDER = 'static/uploads'
    MAX_CONTENT_LENGTH = 50 * 1024 * 1024  # 50MB max file size
    
    # Allowed file extensions
    ALLOWED_IMAGE_EXTENSIONS = {'jpg', 'jpeg', 'png', 'webp'}
    ALLOWED_EMAIL_EXTENSIONS = {'eml', 'msg'}
    ALLOWED_BROWSER_EXTENSIONS = {'json', 'txt', 'log', 'csv', 'db', 'sqlite', 'sqlite3'}
    ALLOWED_EXTENSIONS = {
        'images': ALLOWED_IMAGE_EXTENSIONS,
        'emails': ALLOWED_EMAIL_EXTENSIONS,
        'browser': ALLOWED_BROWSER_EXTENSIONS,
    }
    
    # Hash Algorithms
    HASH_ALGORITHMS = ['md5', 'sha1', 'sha256']
    
    # ELA Settings
    ELA_QUALITY = 90
    ELA_SCALE = 15
    
    # CNN Model Path (for image tampering detection)
    CNN_MODEL_PATH = 'models/casia_ela_mobilenetv2_model.keras'
    CNN_EXPECTS_ELA = True
    CNN_ELA_QUALITY = 90

    # Deepfake model path
    DEEPFAKE_MODEL_PATH = 'models/deepfake_best_v2.keras'
    # For single-output deepfake models:
    # - 'real' means model output is P(Real), so deepfake score = 1 - output
    # - 'fake' means model output is P(Fake), so deepfake score = output
    # - 'auto' resolves direction from supporting forensic evidence when the
    #   saved model does not embed class-label metadata.
    DEEPFAKE_OUTPUT_MEANING = 'real'   # Model output = P(Real); deepfake_prob = 1 - output
    
    # Report Settings
    REPORT_OUTPUT_DIR = 'static/reports'
    REPORT_TEMPLATE = 'forensic_report_template.html'
    
    # Forensic Metadata
    EXAMINER_NAME = os.environ.get('EXAMINER_NAME') or 'Digital Forensic Examiner'
    ORGANIZATION = os.environ.get('ORGANIZATION') or 'Forensic Analysis Lab'
    
    # Logging
    LOG_FILE = 'forensic_analysis.log'
    LOG_LEVEL = 'INFO'
    
    # Analysis Thresholds
    TAMPERING_CONFIDENCE_THRESHOLD = 0.7
    PHISHING_RISK_THRESHOLD = 0.6

    # Image overall risk weighting (CNN tampering model gets higher importance)
    IMAGE_RISK_WEIGHTS = {
        'cnn': 0.7,
        'ela': 0.2
    }
    
    @staticmethod
    def init_app(app):
        """Initialize application directories"""
        os.makedirs(Config.UPLOAD_FOLDER, exist_ok=True)
        os.makedirs(Config.REPORT_OUTPUT_DIR, exist_ok=True)
        os.makedirs('models', exist_ok=True)
        os.makedirs('logs', exist_ok=True)
