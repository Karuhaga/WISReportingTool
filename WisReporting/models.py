import hashlib
import hmac

import pyodbc
from sqlalchemy import null

from WisReporting import app, login_manager
from flask_login import UserMixin
from flask_bcrypt import Bcrypt
from datetime import datetime
from WisReporting.database import get_db_connection
from WisReporting import mail  # Import mail from __init__.py
from flask_mail import Message
from collections import defaultdict

bcrypt = Bcrypt(app)  # Initialize bcrypt


@login_manager.user_loader
def load_user(username):
    return User.get_by_username(username)  # User lookup


# User model for Flask-Login
class User(UserMixin):
    def __init__(self, id=None, username=None, fname=None, mname=None, sname=None, password_hash=None,
                 EMAILID=None, ISDELETED=None):
        self.id = id
        self.username = username
        self.fname = fname
        self.mname = mname
        self.sname = sname
        self.password_hash = password_hash
        self.EMAILID = EMAILID
        self.ISDELETED = ISDELETED

    @staticmethod
    def get_by_username(username):
        conn = get_db_connection()
        if conn is None:
            return None

        cursor = conn.cursor()
        cursor.execute(
            "SELECT USERID, USERNAME, PWD, DISPLAYNAME, EMAILID, ISDELETED FROM MST_USER WHERE USERNAME = ?",
            (username,)
        )
        row = cursor.fetchone()
        conn.close()

        if row:
            return User(id=row[0], username=row[1], password_hash=row[2], fname=None, mname=None, sname=row[3],
                        EMAILID=row[4], ISDELETED=row[5])
        return None

    @staticmethod
    def load_user(self, username):
        conn = get_db_connection()
        if conn is None:
            return None

        cursor = conn.cursor()
        try:
            cursor.execute(
                "SELECT ID, Username, Fname, Mname, Sname, Password, Email FROM users WHERE Username = ?",
                (username,)
            )
            row = cursor.fetchone()
            if row:
                return User(row.id, row.username, row.fname, row.mname, row.sname, row.password, row.email)
            return None
        except Exception as e:
            print("Database error:", e)
            return None
        finally:
            cursor.close()
            conn.close()

    def get_id(self):
        return self.username

    @staticmethod
    def create_user_from_ldap(username, fname, sname, email):
        conn = get_db_connection()
        if conn is None:
            print("Could not connect to DB for LDAP user creation")
            return None

        cursor = conn.cursor()
        try:
            cursor.execute("""
                INSERT INTO users (Username, Fname, Mname, Sname, Password, Email, organisation_unit_id, organisation_unit_tier_id, is_active)
                VALUES (?, ?, '', ?, '', ?, 0, 0, 1)
            """, (username, fname, sname, email))
            conn.commit()
            print(f"User {username} created successfully from LDAP")
        except Exception as e:
            print(f"Error inserting LDAP user {username}: {e}")
        finally:
            cursor.close()
            conn.close()

    @staticmethod
    def hash_password(password):
        """
        Generate MD5 hash of the input password
        (Equivalent to the ASP.NET GetMD5 function)
        """
        # Convert string to bytes (UTF-8 is safer than ASCII)
        password_bytes = password.encode('utf-8')

        # Create MD5 hash
        md5_hash = hashlib.md5(password_bytes)

        # Convert to hexadecimal string
        return md5_hash.hexdigest()

    def check_password(self, password):
        if not self.password_hash:
            # No local password hash set
            return False
        try:
            print("DB HASH:", self.password_hash)
            print("INPUT HASH:", self.hash_password(password))
            # Hash the input password using the class method
            hashed_input = self.hash_password(password)

            # Compare with stored hash
            return hashed_input == self.password_hash
        except ValueError as e:
            current_app.logger.warning(f"Invalid password hash for user '{self.username}': {e}")
            return False


class Project:
    def __init__(self, id=None, project_code=None, project_name=None, project_objective=None, project_start_date=None,
                 project_end_date=None, project_status=None):
        self.id = id
        self.project_code = project_code
        self.project_name = project_name
        self.project_objective = project_objective
        self.project_start_date = project_start_date
        self.project_end_date = project_end_date
        self.project_status = project_status

    @staticmethod
    def get_projects_details():
        conn = get_db_connection()
        if conn is None:
            return []  # Return empty list if the database connection fails

        cursor = conn.cursor()

        try:
            # Fetch submitted reconciliations
            query = """
                        SELECT * FROM TRN_PROJECT_DETAILS ORDER BY PROJECTNAME;
                    """
            cursor.execute(query, )
            result = cursor.fetchall()

            # Convert query result into list of Reconciliation objects
            project_details = [
                Project(id=row.PROJECTID, project_code=row.PROJECTCODE, project_name=row.PROJECTNAME,
                        project_objective=row.OBJECTIVE, project_start_date=row.PROJECTSTARTDATE,
                        project_end_date=row.PROJECTENDDATE, project_status=row.PROJECTSTATUS)
                for row in result
            ]
            return project_details
        except Exception as e:
            print("Database error:", e)
            return []
        finally:
            cursor.close()
            conn.close()


class PAP:
    def __init__(self, id=None, hhid=None, pap_uid=None, pap_name=None, pap_residence_status=None, pap_sex=None,
                 pad_dob=None, pap_district=None, pap_county=None, pap_sub_county=None, pap_parish=None,
                 pap_village=None, plot_reference=None, pap_marital_status=None, pap_tribe=None, pap_religion=None,
                 pap_occupation=None, create_date=None, pap_photo=None):
        self.id = id
        self.hhid = hhid
        self.pap_uid = pap_uid
        self.pap_name = pap_name
        self.pap_residence_status = pap_residence_status
        self.pap_sex = pap_sex
        self.pad_dob = pad_dob
        self.pap_district = pap_district
        self.pap_county = pap_county
        self.pap_sub_county = pap_sub_county
        self.pap_parish = pap_parish
        self.pap_village = pap_village
        self.plot_reference = plot_reference
        self.pap_marital_status = pap_marital_status
        self.pap_tribe = pap_tribe
        self.pap_religion = pap_religion
        self.pap_occupation = pap_occupation
        self.create_date = create_date
        self.pap_photo = pap_photo

    @staticmethod
    def get_pap_list(project_id):
        conn = get_db_connection()
        if conn is None:
            return []  # Return empty list if the database connection fails

        cursor = conn.cursor()

        try:
            # Fetch submitted reconciliations
            query = """
                        SELECT 
                            HHID, PAP_UID, PAPNAME, DISTRICT, PLOTREFERENCE, CREATEDDATE
                        FROM TRN_PAP_HOUSEHOLD 
                        WHERE PROJECTID = ?
                        ORDER BY HHID DESC;
                    """
            cursor.execute(query, (project_id,))
            result = cursor.fetchall()

            pap_details = [
                PAP(hhid=row.HHID, pap_uid=row.PAP_UID, pap_name=row.PAPNAME, pap_district=row.DISTRICT,
                    plot_reference=row.PLOTREFERENCE, create_date=row.CREATEDDATE)
                for row in result
            ]
            return pap_details
        except Exception as e:
            print("Database error:", e)
            return []
        finally:
            cursor.close()
            conn.close()

    @staticmethod
    def get_pap_identification_info(paphhid):
        conn = get_db_connection()
        if conn is None:
            return []  # Return empty list if the database connection fails

        cursor = conn.cursor()

        try:
            query = """
                        SELECT 
                            a.HHID,
                            a.PAP_UID,
                            a.PAPNAME,
                            CASE 
                                WHEN a.ISRESIDENT = 'Yes' THEN 'Resident'
                                ELSE 'Non Resident'
                            END AS RESIDENCE_STATUS,
                            a.SEX,
                            a.DATEOFBIRTH,
                            a.DISTRICT,
                            a.COUNTY,
                            a.SUBCOUNTY,
                            a.PARISH,
                            a.VILLAGE,
                            a.PLOTREFERENCE,
                            a.MARITALSTATUS,
                            a.TRIBE,
                            b.RELIGIONNAME,
                            c.OCCUPATIONNAME,
                            a.CREATEDDATE,
                            a.PAPPHOTO
                        FROM TRN_PAP_HOUSEHOLD a
                        LEFT OUTER JOIN MST_RELIGION b 
                            ON a.RELIGIONID = b.RELIGIONID
                        LEFT OUTER JOIN MST_MAIN_OCCUPATION c
                            ON a.OCCUPATIONID = c.OCCUPATIONID
                        WHERE a.HHID = ?;
                    """
            cursor.execute(query, (paphhid,))
            result = cursor.fetchall()

            pap_details = [
                PAP(hhid=row.HHID, pap_uid=row.PAP_UID, pap_sex=row.SEX, pad_dob=row.DATEOFBIRTH, pap_name=row.PAPNAME,
                    pap_residence_status=row.RESIDENCE_STATUS, pap_district=row.DISTRICT, pap_county=row.COUNTY,
                    pap_sub_county=row.SUBCOUNTY, pap_parish=row.PARISH, pap_village=row.VILLAGE,
                    plot_reference=row.PLOTREFERENCE, pap_marital_status=row.MARITALSTATUS,
                    pap_tribe=row.TRIBE, pap_religion=row.RELIGIONNAME, pap_occupation=row.OCCUPATIONNAME,
                    create_date=row.CREATEDDATE, pap_photo=row.PAPPHOTO)
                for row in result
            ]
            return pap_details
        except Exception as e:
            print("Database error:", e)
            return []
        finally:
            cursor.close()
            conn.close()


class Audit:
    def __init__(self, id=None, user_id=None, name=None, action=None, details=None, date_time=None, ip_address=None,
                 username=None):
        self.id = id
        self.user_id = user_id
        self.name = name
        self.action = action
        self.details = details
        self.date_time = date_time
        self.ip_address = ip_address
        self.username = username

    @staticmethod
    def log_audit_trail(user_id, action, details="", ip_address=None):
        conn = get_db_connection()
        if conn is None:
            return None  # Handle database connection failure

        cursor = conn.cursor()

        try:
            cursor.execute("""
                INSERT INTO audit_trail (user_id, action, details, timestamp, ip_address)
                VALUES (?, ?, ?, ?, ?)
            """, (
                user_id,
                action,
                details,
                datetime.now(),
                ip_address
            ))
            conn.commit()
            return action
        except Exception as e:
            print(f"Error while updating audit trail: {e}")
        finally:
            cursor.close()
            conn.close()

    @staticmethod
    def get_all_audit_trail_records():
        conn = get_db_connection()
        if conn is None:
            return []  # Return empty list if the database connection fails

        cursor = conn.cursor()

        try:
            # Fetch submitted reconciliations
            query = """
                        SELECT at.id, at.user_id, u.Username AS username, 
                        LTRIM(RTRIM(COALESCE(u.Fname + ' ' + u.Mname + ' ' + u.Sname, ''))) AS name, 
                        at.action, at.details, at.timestamp as date_time, at.ip_address 
                        FROM audit_trail at
                        LEFT OUTER JOIN users u ON at.user_id = u.ID
                        ORDER BY at.timestamp DESC;
                    """
            cursor.execute(query, )
            result = cursor.fetchall()

            # Convert query result into list of Reconciliation objects
            audit_trail_records = [
                Audit(id=row.id, user_id=row.user_id, username=row.username, name=row.name, action=row.action,
                      details=row.details, date_time=row.date_time, ip_address=row.ip_address)
                for row in result
            ]
            return audit_trail_records
        except Exception as e:
            print("Database error:", e)
            return []
        finally:
            cursor.close()
            conn.close()
