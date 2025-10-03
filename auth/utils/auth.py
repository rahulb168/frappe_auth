# ---- Helper functions ----

import datetime
import hashlib
import random
import secrets

import frappe
import jwt
from frappe.utils import add_to_date, get_site_name, now_datetime


def _generate_otp(length=6):
    return "".join([str(random.randint(0, 9)) for _ in range(length)])

def hash_otp(otp):
    """Placeholder for securely hashing the OTP before storing."""
    # Salt and pepper are highly recommended here for production
    return hashlib.sha256(str(otp).encode()).hexdigest()

def _store_otp(mobile_no, otp, validity):
    """
    Stores a hashed OTP securely in the 'Mobile OTP' DocType.

    :param mobile_no: The mobile number (also the document name, due to autoname).
    :param otp: The plain text OTP to be hashed and stored.
    :param validity: The expiration time in seconds (e.g., 300 for 5 minutes).
    """
    
    # 1. Calculate the expiration time
    expires_on = add_to_date(now_datetime(), seconds=validity)
    
    # 2. Hash the OTP (CRITICAL for security)
    otp_hash = hash_otp(otp)
    
    # 3. Try to get the existing document (autoname is field:mobile_no)
    doc_name = mobile_no
    
    if frappe.db.exists("Mobile OTP", doc_name):
        # 4. If record exists, update the record
        doc = frappe.get_doc("Mobile OTP", doc_name)
        
        doc.otp_hash = otp_hash
        doc.expires_on = expires_on
        doc.attempts = 0 # Reset attempts on new OTP
        doc.is_verified = 0
        
        doc.save(ignore_permissions=True)
        frappe.db.commit()
        
    else:
        # 5. If no record exists, create a new one
        # Note: Your DocType has "unique": 1 on user_id and "reqd": 1
        # To create a new OTP document, we must first find/link the user
        
        user_name = frappe.db.get_value("User", {"mobile_no": mobile_no})
        
        if not user_name:
             # Handle case where mobile number is not linked to any User
             frappe.throw(f"No active user found with mobile number {mobile_no}")

        doc = frappe.get_doc({
            "doctype": "Mobile OTP",
            "mobile_no": mobile_no,
            "user_id": user_name, # Link to the found User
            "otp_hash": otp_hash,
            "expires_on": expires_on,
            "attempts": 0,
            "is_verified": 0
        })
        
        doc.insert(ignore_permissions=True)
        frappe.db.commit()

    return doc

def _send_otp(mobile_no, otp):
    """
    Integrate with SMS gateway
    Return True if sent successfully
    """
    # Example placeholder
    print(f"Sending OTP {otp} to {mobile_no}")
    return True





def generate_access_token(user, expires_hours=1):
    secret = get_jwt_secret()
    payload = {
        "type": "access",
        "user": user,
        "exp": datetime.datetime.utcnow() + datetime.timedelta(hours=expires_hours),
        "iat": datetime.datetime.utcnow(),
        "site": get_site_name(frappe.local.site),
        "jti": secrets.token_hex(16)  # Unique token ID
    }
    return jwt.encode(payload, secret, algorithm="HS256")

def generate_refresh_token(user, expires_days=30):
    secret = get_jwt_secret()
    payload = {
        "type": "refresh", 
        "user": user,
        "exp": datetime.datetime.utcnow() + datetime.timedelta(days=expires_days),
        "iat": datetime.datetime.utcnow(),
        "site": get_site_name(frappe.local.site),
        "jti": secrets.token_hex(16)
    }
    return jwt.encode(payload, secret, algorithm="HS256")

def get_jwt_secret():
    """Get JWT secret from site config"""
    secret = frappe.conf.get("jwt_secret")
    return secret
