import datetime
import hashlib
import random
from functools import wraps
import frappe
import jwt
from frappe import _
from frappe.utils import add_to_date, get_datetime, get_site_name, now_datetime
from auth.utils.auth import get_jwt_secret
from frappe.auth import LoginManager

JWT_SECRET = frappe.get_conf().get("jwt_secret") or "wihWWyKT72eQZq8D69rfYJ8xy0PbhBe+bwWN839Ei7bmGgUqTAXWp09OJPsqtfsw"
JWT_EXP_HOURS = 24

OTP_VALIDITY_SECONDS = 300  # 5 minutes






def jwt_required(f):
    """JWT decorator that works with Frappe's session system"""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        # For API requests with JWT, we need to bypass Frappe's session check
        auth_header = frappe.get_request_header("Authorization")
        
        if auth_header and auth_header.startswith("Bearer "):
            # JWT authentication
            try:
                token = auth_header.split(" ")[1]
                payload = jwt.decode(token, JWT_SECRET, algorithms=["HS256"])
                user = payload.get("user")
                if user and frappe.db.exists("User", user):
                    print('------???', user)
                    # Temporarily set user for this request
                    frappe.set_user(user)
                else:
                    frappe.throw(_("Invalid user in token"), frappe.AuthenticationError)
                    
            except Exception as e:
                frappe.throw(_("JWT authentication failed"), frappe.AuthenticationError)
        else:
            # Fall back to session authentication
            if frappe.session.user == "Guest":
                frappe.throw(_("Authentication required"), frappe.AuthenticationError)

        return f(*args, **kwargs)
    return decorated_function



# @frappe.whitelist(allow_guest=True)
# def list_customers():
#     """JWT protected API without decorator"""
#     try:
#         # Get authorization header
#         auth_header = frappe.get_request_header("Authorization")
#         print(f"Auth Header: {auth_header}")  # Debug
        
#         if not auth_header:
#             return {
#                 "success": False,
#                 "error": "Authorization header missing"
#             }
        
#         # Extract token
#         if auth_header.startswith("Bearer "):
#             token = auth_header.split(" ")[1]
#         else:
#             token = auth_header
        
#         print(f"Token: {token}")  # Debug token
        
#         # Validate token format
#         if not token or token == "null" or token == "undefined":
#             return {
#                 "success": False,
#                 "error": "Token is empty or invalid"
#             }
        
#         # Check if token has proper JWT format (3 segments)
#         segments = token.split('.')
#         if len(segments) != 3:
#             return {
#                 "success": False,
#                 "error": f"Invalid token format. Expected 3 segments, got {len(segments)}",
#                 "token_segments": len(segments)
#             }
        
#         # Decode and verify token
#         payload = jwt.decode(token, JWT_SECRET, algorithms=["HS256"])
#         user = payload.get("user")
        
#         if not user:
#             return {
#                 "success": False,
#                 "error": "No user in token payload"
#             }
        
#         # Verify user exists
#         if not frappe.db.exists("User", user):
#             return {
#                 "success": False,
#                 "error": f"User {user} not found"
#             }
        
#         print(f"Authenticated user: {user}")
        
#         # Get customers
#         customers = frappe.get_all(
#             "Customer",
#             fields=["name", "customer_name", "email", "mobile_no", "status"]
#         )
        
#         return {
#             "success": True,
#             "customers": customers,
#             "user": user,
#             "count": len(customers)
#         }
        
#     except jwt.ExpiredSignatureError:
#         return {
#             "success": False,
#             "error": "Token expired"
#         }
#     except jwt.InvalidTokenError as e:
#         return {
#             "success": False,
#             "error": f"Invalid token: {str(e)}"
#         }
#     except Exception as e:
#         frappe.log_error(f"Error in list_customers: {str(e)}")
#         return {
#             "success": False,
#             "error": f"Authentication failed: {str(e)}"
#         }


@jwt_required
@frappe.whitelist(allow_guest=True)
def list_customers():
    user = frappe.session.user
    print(user)
    return frappe.get_all(
        "Customer",
        fields=["customer_name", "email", "mobile_no", "status"]
    )

@frappe.whitelist(allow_guest=True)
@jwt_required
def get_profile():
    user = frappe.session.user
    print("Inside API:", user)
    doc = frappe.get_doc("User", user)
    return {
        "name": doc.name,
        "email": doc.email,
        "mobile_no": doc.mobile_no
    }

# user create
# 


@frappe.whitelist(allow_guest=True)
def request_login_otp(mobile_no):
    """
    Sends OTP to a registered mobile number for login.
    """
    mobile_no = str(mobile_no).strip()

    # Validate mobile number format
    if not mobile_no.isdigit() or len(mobile_no) < 10:
        frappe.throw(_("Invalid mobile number"))

    # Check if user exists
    user = frappe.get_all("User", filters={"mobile_no": mobile_no}, limit=1)
    if not user:
        frappe.throw(_("No user found with this mobile number"))

    # Generate OTP
    rand_otp = _generate_otp()

    # Store OTP in a temporary DocType or cache
    _store_otp(mobile_no, rand_otp, OTP_VALIDITY_SECONDS)

    # Send OTP (custom function)
    sent = _send_otp(mobile_no, rand_otp)
    if not sent:
        frappe.throw(_("Failed to send OTP. Please try again later."))

    # Mask mobile for response
    masked_mobile = f"{mobile_no[:2]}******{mobile_no[-2:]}"

    return {
        "status": "success",
        "message": _("OTP has been sent"),
        "mobile": masked_mobile,
        "validity_seconds": OTP_VALIDITY_SECONDS
    }


@frappe.whitelist(allow_guest=True)
def verify_otp(mobile_no, otp):
    """
    Mobile number + OTP login
    Returns JWT token for the user and starts Frappe session
    """
    mobile_no = str(mobile_no).strip()

    # Validate mobile number format
    if not mobile_no.isdigit() or len(mobile_no) < 10:
        frappe.throw(_("Invalid mobile number"))

    # Get User
    user_list = frappe.get_all("User", filters={"mobile_no": mobile_no}, limit=1)
    if not user_list:
        frappe.throw(_("User not found"), frappe.AuthenticationError)
    user = user_list[0].name

    # Get OTP record
    otp_doc = frappe.get_all("Mobile OTP", filters={"mobile_no": mobile_no}, limit=1)
    if not otp_doc:
        frappe.throw(_("OTP not requested or expired"), frappe.AuthenticationError)
    otp_doc = frappe.get_doc("Mobile OTP", otp_doc[0].name)

    # Check OTP already verified
    if otp_doc.is_verified:
        frappe.throw(_("OTP already used"), frappe.AuthenticationError)

    # Check expiry
    if otp_doc.expires_on < frappe.utils.now_datetime():
        frappe.throw(_("OTP expired"), frappe.AuthenticationError)

    # Check attempts
    if otp_doc.attempts >= 3:
        frappe.throw(_("Too many failed attempts. Please request a new OTP."), frappe.AuthenticationError)

    # Verify OTP
    if hash_otp(otp) != otp_doc.otp_hash:
        otp_doc.attempts += 1
        otp_doc.save(ignore_permissions=True)
        frappe.db.commit()
        frappe.throw(_("Invalid OTP"), frappe.AuthenticationError)

    # OTP is valid
    otp_doc.is_verified = 1
    otp_doc.attempts = 0
    otp_doc.save(ignore_permissions=True)
    frappe.db.commit()

    # --- PROPERLY SET USER SESSION ---
    # This is the ONLY place where we should set the session
    frappe.local.login_manager.user = user
    frappe.local.login_manager.post_login()
    
    print(f"Session set for user: {frappe.session.user}")
    
    # Generate JWT
    token = generate_jwt_token(user)

    # Debug: Print token info
    print(f"Generated token for user: {user}")
    print(f"Token: {token}")

    # Verify the token can be decoded
    try:
        decoded = jwt.decode(token, JWT_SECRET, algorithms=["HS256"])
        print(f"Token verified: {decoded}")
    except Exception as e:
        print(f"Token verification failed: {e}")

    return {
        "user": user,
        "token": token,
        "message": _("Login successful")
    }























# ---- Helper functions ----
def generate_jwt_token(user):
    """Generates JWT token for a user"""
    payload = {
        "user": user,
        "exp": datetime.datetime.utcnow() + datetime.timedelta(hours=JWT_EXP_HOURS)
    }
    return jwt.encode(payload, JWT_SECRET, algorithm="HS256")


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
