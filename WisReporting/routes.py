from WisReporting import app, os, allowed_file
from WisReporting.models import (User, Project, PAP, Audit)
from WisReporting.forms import LoginForm
from flask import render_template, redirect, url_for, flash, request, jsonify, session, send_from_directory, abort
import re
import base64
from flask_login import login_user, logout_user, login_required, current_user
from werkzeug.utils import secure_filename
from datetime import datetime
from WisReporting.rbac import role_required
import json
import threading
from WisReporting import app


@app.route('/', methods=['GET', 'POST'])
@app.route('/login', methods=['GET', 'POST'])
def login_page():
    form = LoginForm()

    if form.validate_on_submit():
        attempted_user = User.get_by_username(form.username.data)

        # Case 1: User not found (invalid username)
        if attempted_user is None:
            flash('Username and/or Password is incorrect. Please try again!', category='danger')

        # Case 2: User found but password incorrect
        elif not attempted_user.check_password(form.password.data):
            flash('Username and/or Password is incorrect. Please try again!', category='danger')

        # Case 3: User found but account is inactive
        elif attempted_user.ISDELETED == 0:
            flash('Your account is disabled. Please contact the System Administrator for assistance.',
                  category='danger')

        # Case 4: Successful login
        else:
            session.permanent = True
            login_user(attempted_user)
            flash('You are logged in!', category='success')

            return redirect(url_for('home_page'))

    return render_template('login.html', form=form)


@app.route('/home', methods=['GET', 'POST'])
@login_required
def home_page():
    if not current_user.is_authenticated:
        return redirect(url_for("login_page"))  # Redirect if user is not authenticated

    all_projects_details = Project.get_projects_details()

    return render_template('home.html', all_projects_details=all_projects_details)


@app.route('/dashboard', methods=['GET', 'POST'])
@login_required
def dashboard_page():
    if not current_user.is_authenticated:
        return redirect(url_for("login_page"))

    # Get project from query parameters
    project_id = request.args.get('project_id')
    project_name = request.args.get('project_name')
    project_code = request.args.get('project_code')

    # Store in session
    if project_id and project_name and project_code:
        session['selected_project'] = {
            'id': project_id,
            'name': project_name,
            'code': project_code
        }

    return render_template('dashboard.html')


@app.route('/report-personal-identification-information', methods=['GET', 'POST'])
@login_required
def report_personal_identification_information_page():
    project = session.get('selected_project')

    selected_project_id = ""
    if project:
        selected_project_id = project.get('id')

    pap_details = PAP.get_pap_list(selected_project_id)

    return render_template('report_personal_identification_information.html', pap_details=pap_details)


@app.route('/get-pap-identification-information/<int:pap_hhid>', methods=['GET'])
@login_required
def get_pap_identification_information(pap_hhid):
    pap_id_infos = PAP.get_pap_identification_info(pap_hhid)
    return jsonify([
        {'hh_id': pap_id_info.hhid, 'pap_uid': pap_id_info.pap_uid, 'pap_name': pap_id_info.pap_name,
         'pap_residence_status': pap_id_info.pap_residence_status,
         'pap_sex': pap_id_info.pap_sex, 'pap_dob': pap_id_info.pad_dob, 'pap_district': pap_id_info.pap_district,
         'pap_county': pap_id_info.pap_county, 'pap_sub_county': pap_id_info.pap_sub_county,
         'pap_parish': pap_id_info.pap_parish, 'pap_village': pap_id_info.pap_village,
         'plot_reference': pap_id_info.plot_reference, 'pap_marital_status': pap_id_info.pap_marital_status,
         'pap_tribe': pap_id_info.pap_tribe, 'pap_religion': pap_id_info.pap_religion,
         'pap_occupation': pap_id_info.pap_occupation, 'create_date': pap_id_info.create_date,
         'pap_photo': base64.b64encode(pap_id_info.pap_photo).decode('utf-8')
         if pap_id_info.pap_photo else None
         }
        for pap_id_info in pap_id_infos
    ])


def is_password_complex(password):
    pattern = r'^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[!@#$%^&*()_\-+=\[\]{};\'":\\|,.<>\/?]).{8,}$'
    return re.match(pattern, password)


@app.route('/logout')
def logout_page():
    # Cache user info BEFORE logout
    user_id = current_user.id
    username = current_user.username

    logout_user()
    session.clear()  # Clear session to prevent stored data

    flash("You are logged out!", category='info')
    return redirect(url_for("login_page"))
