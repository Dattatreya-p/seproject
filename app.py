from datetime import datetime
from functools import wraps
import os
import sqlite3
from flask import Flask, render_template, request, redirect, url_for, session, flash, g, abort
from werkzeug.security import generate_password_hash, check_password_hash

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, 'omcms.db')
app = Flask(__name__)
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', 'change-this-secret-key-before-deployment')
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'


def get_db():
    if 'db' not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
        g.db.execute('PRAGMA foreign_keys = ON')
    return g.db


@app.teardown_appcontext
def close_db(_error=None):
    db = g.pop('db', None)
    if db is not None:
        db.close()


def init_db():
    db = get_db()
    db.executescript('''
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        email TEXT NOT NULL UNIQUE,
        phone TEXT,
        password_hash TEXT NOT NULL,
        role TEXT NOT NULL CHECK(role IN ('patient','doctor','admin')),
        specialty TEXT,
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS slots (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        doctor_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        slot_date TEXT NOT NULL,
        slot_time TEXT NOT NULL,
        UNIQUE(doctor_id, slot_date, slot_time)
    );
    CREATE TABLE IF NOT EXISTS appointments (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        patient_id INTEGER NOT NULL REFERENCES users(id),
        doctor_id INTEGER NOT NULL REFERENCES users(id),
        slot_id INTEGER NOT NULL UNIQUE REFERENCES slots(id),
        status TEXT NOT NULL DEFAULT 'Booked' CHECK(status IN ('Booked','Completed','Cancelled')),
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS records (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        appointment_id INTEGER NOT NULL UNIQUE REFERENCES appointments(id) ON DELETE CASCADE,
        diagnosis TEXT NOT NULL,
        notes TEXT,
        prescription TEXT,
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );
    ''')
    # Demo accounts are created only when the database is first initialized.
    demo = [
        ('System Admin', 'admin@omcms.demo', '9999999999', 'admin123', 'admin', None),
        ('Dr. Ananya Rao', 'doctor@omcms.demo', '9888888888', 'doctor123', 'doctor', 'General Physician'),
        ('Dr. Rahul Kumar', 'doctor2@omcms.demo', '9777777777', 'doctor123', 'doctor', 'Dermatology'),
    ]
    for name, email, phone, password, role, specialty in demo:
        exists = db.execute('SELECT id FROM users WHERE email=?', (email,)).fetchone()
        if not exists:
            db.execute('INSERT INTO users(name,email,phone,password_hash,role,specialty) VALUES(?,?,?,?,?,?)',
                       (name, email, phone, generate_password_hash(password), role, specialty))
    db.commit()


@app.before_request
def prepare_database():
    init_db()
    if 'user_id' in session:
        g.current_user = get_db().execute('SELECT * FROM users WHERE id=?', (session['user_id'],)).fetchone()
        if g.current_user is None:
            session.clear()


@app.context_processor
def inject_user():
    return {'current_user': getattr(g, 'current_user', None)}


def login_required(role=None):
    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if not getattr(g, 'current_user', None):
                flash('Please log in to continue.', 'warning')
                return redirect(url_for('login'))
            if role and g.current_user['role'] != role:
                abort(403)
            return view(*args, **kwargs)
        return wrapped
    return decorator


@app.route('/')
def home():
    doctors = get_db().execute("SELECT id,name,specialty FROM users WHERE role='doctor' ORDER BY name").fetchall()
    return render_template('home.html', doctors=doctors)


@app.route('/register', methods=['GET','POST'])
def register():
    if request.method == 'POST':
        name = request.form.get('name','').strip()
        email = request.form.get('email','').strip().lower()
        phone = request.form.get('phone','').strip()
        password = request.form.get('password','')
        if not name or not email or len(password) < 8:
            flash('Enter your name and email. Password must contain at least 8 characters.', 'danger')
        else:
            try:
                db = get_db()
                db.execute("INSERT INTO users(name,email,phone,password_hash,role) VALUES(?,?,?,?, 'patient')",
                           (name,email,phone,generate_password_hash(password)))
                db.commit()
                flash('Registration successful. Please log in.', 'success')
                return redirect(url_for('login'))
            except sqlite3.IntegrityError:
                flash('That email address is already registered.', 'danger')
    return render_template('register.html')


@app.route('/login', methods=['GET','POST'])
def login():
    if request.method == 'POST':
        email = request.form.get('email','').strip().lower()
        password = request.form.get('password','')
        user = get_db().execute('SELECT * FROM users WHERE email=?', (email,)).fetchone()
        if user and check_password_hash(user['password_hash'], password):
            session.clear()
            session['user_id'] = user['id']
            flash('Welcome back, ' + user['name'] + '!', 'success')
            return redirect(url_for('dashboard'))
        flash('Invalid email or password.', 'danger')
    return render_template('login.html')


@app.route('/logout')
def logout():
    session.clear()
    flash('You have been logged out.', 'info')
    return redirect(url_for('home'))


@app.route('/dashboard')
@login_required()
def dashboard():
    role = g.current_user['role']
    if role == 'patient':
        appointments = get_db().execute('''SELECT a.*, d.name doctor_name, d.specialty, s.slot_date, s.slot_time,
            r.diagnosis,r.notes,r.prescription FROM appointments a JOIN users d ON d.id=a.doctor_id
            JOIN slots s ON s.id=a.slot_id LEFT JOIN records r ON r.appointment_id=a.id
            WHERE a.patient_id=? ORDER BY s.slot_date DESC,s.slot_time DESC''', (g.current_user['id'],)).fetchall()
        doctors = get_db().execute("SELECT id,name,specialty FROM users WHERE role='doctor' ORDER BY name").fetchall()
        return render_template('patient_dashboard.html', appointments=appointments, doctors=doctors)
    if role == 'doctor':
        db = get_db()
        slots = db.execute('SELECT * FROM slots WHERE doctor_id=? ORDER BY slot_date,slot_time', (g.current_user['id'],)).fetchall()
        appointments = db.execute('''SELECT a.*, p.name patient_name,p.phone,s.slot_date,s.slot_time,
            r.diagnosis,r.notes,r.prescription FROM appointments a JOIN users p ON p.id=a.patient_id
            JOIN slots s ON s.id=a.slot_id LEFT JOIN records r ON r.appointment_id=a.id
            WHERE a.doctor_id=? ORDER BY s.slot_date,s.slot_time''', (g.current_user['id'],)).fetchall()
        return render_template('doctor_dashboard.html', slots=slots, appointments=appointments)
    users = get_db().execute('SELECT id,name,email,phone,role,specialty,created_at FROM users ORDER BY created_at DESC').fetchall()
    return render_template('admin_dashboard.html', users=users)


@app.route('/doctors')
def doctors():
    specialty = request.args.get('specialty','').strip()
    if specialty:
        results = get_db().execute("SELECT id,name,specialty FROM users WHERE role='doctor' AND specialty LIKE ? ORDER BY name", ('%'+specialty+'%',)).fetchall()
    else:
        results = get_db().execute("SELECT id,name,specialty FROM users WHERE role='doctor' ORDER BY name").fetchall()
    return render_template('doctors.html', doctors=results, specialty=specialty)


@app.route('/book/<int:doctor_id>', methods=['GET','POST'])
@login_required('patient')
def book(doctor_id):
    db = get_db()
    doctor = db.execute("SELECT * FROM users WHERE id=? AND role='doctor'", (doctor_id,)).fetchone()
    if doctor is None:
        abort(404)
    if request.method == 'POST':
        slot_id = request.form.get('slot_id','')
        slot = db.execute('SELECT * FROM slots WHERE id=? AND doctor_id=? AND slot_date>=date(\'now\')', (slot_id,doctor_id)).fetchone()
        if not slot:
            flash('Please choose a valid future slot.', 'danger')
        else:
            try:
                db.execute("INSERT INTO appointments(patient_id,doctor_id,slot_id) VALUES(?,?,?)",
                           (g.current_user['id'],doctor_id,slot['id']))
                db.commit()
                flash('Appointment booked successfully.', 'success')
                return redirect(url_for('dashboard'))
            except sqlite3.IntegrityError:
                flash('That slot has already been booked. Please select another.', 'danger')
    slots = db.execute('''SELECT s.* FROM slots s LEFT JOIN appointments a ON a.slot_id=s.id
        WHERE s.doctor_id=? AND a.id IS NULL AND s.slot_date>=date('now') ORDER BY s.slot_date,s.slot_time''', (doctor_id,)).fetchall()
    return render_template('book.html', doctor=doctor, slots=slots)


@app.route('/doctor/slots', methods=['POST'])
@login_required('doctor')
def add_slot():
    slot_date = request.form.get('slot_date','')
    slot_time = request.form.get('slot_time','')
    try:
        date_value = datetime.strptime(slot_date, '%Y-%m-%d').date()
        datetime.strptime(slot_time, '%H:%M')
        if date_value < datetime.now().date():
            raise ValueError
        db = get_db()
        db.execute('INSERT INTO slots(doctor_id,slot_date,slot_time) VALUES(?,?,?)',
                   (g.current_user['id'],slot_date,slot_time))
        db.commit()
        flash('Availability slot added.', 'success')
    except ValueError:
        flash('Choose a valid date and time (today or a future date).', 'danger')
    except sqlite3.IntegrityError:
        flash('You already added that slot.', 'danger')
    return redirect(url_for('dashboard'))


@app.route('/doctor/appointment/<int:appointment_id>/complete', methods=['POST'])
@login_required('doctor')
def complete_appointment(appointment_id):
    diagnosis = request.form.get('diagnosis','').strip()
    notes = request.form.get('notes','').strip()
    prescription = request.form.get('prescription','').strip()
    if not diagnosis:
        flash('Diagnosis is required to complete a consultation.', 'danger')
        return redirect(url_for('dashboard'))
    db = get_db()
    appointment = db.execute('SELECT * FROM appointments WHERE id=? AND doctor_id=?',
                             (appointment_id,g.current_user['id'])).fetchone()
    if not appointment or appointment['status'] == 'Cancelled':
        abort(404)
    db.execute("UPDATE appointments SET status='Completed' WHERE id=?", (appointment_id,))
    db.execute('''INSERT INTO records(appointment_id,diagnosis,notes,prescription) VALUES(?,?,?,?)
        ON CONFLICT(appointment_id) DO UPDATE SET diagnosis=excluded.diagnosis,notes=excluded.notes,prescription=excluded.prescription''',
        (appointment_id,diagnosis,notes,prescription))
    db.commit()
    flash('Consultation completed and record saved.', 'success')
    return redirect(url_for('dashboard'))


@app.route('/appointment/<int:appointment_id>/cancel', methods=['POST'])
@login_required('patient')
def cancel_appointment(appointment_id):
    db = get_db()
    result = db.execute("UPDATE appointments SET status='Cancelled' WHERE id=? AND patient_id=? AND status='Booked'",
                        (appointment_id,g.current_user['id']))
    db.commit()
    flash('Appointment cancelled.' if result.rowcount else 'Appointment could not be cancelled.',
          'success' if result.rowcount else 'warning')
    return redirect(url_for('dashboard'))


@app.route('/admin/doctors', methods=['POST'])
@login_required('admin')
def create_doctor():
    name=request.form.get('name','').strip(); email=request.form.get('email','').strip().lower()
    phone=request.form.get('phone','').strip(); specialty=request.form.get('specialty','').strip()
    password=request.form.get('password','')
    if not all([name,email,specialty]) or len(password)<8:
        flash('Enter all doctor details. Password must be at least 8 characters.', 'danger')
    else:
        try:
            db=get_db(); db.execute("INSERT INTO users(name,email,phone,password_hash,role,specialty) VALUES(?,?,?,?, 'doctor',?)",
                (name,email,phone,generate_password_hash(password),specialty)); db.commit()
            flash('Doctor account created.', 'success')
        except sqlite3.IntegrityError:
            flash('Email address is already in use.', 'danger')
    return redirect(url_for('dashboard'))


@app.errorhandler(403)
def forbidden(_error):
    return render_template('error.html', code=403, message='You do not have permission to view this page.'), 403


@app.errorhandler(404)
def not_found(_error):
    return render_template('error.html', code=404, message='The requested page or record was not found.'), 404


if __name__ == '__main__':
    app.run(debug=True)
