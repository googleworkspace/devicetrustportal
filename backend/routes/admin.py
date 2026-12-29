# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

import os
from typing import Optional
from pydantic import BaseModel
from fastapi import APIRouter, Header, HTTPException, Depends
from google.oauth2 import id_token
from google.auth.transport import requests
from backend.services.config_service import config_service, TenantConfig
from backend.services.directory_service import directory_service

router = APIRouter(prefix="/api/admin", tags=["Admin"])

_GOOGLE_AUTH_REQUEST = requests.Request()
# Allow cryptographically verified Google ID tokens to sustain an active portal session
# for up to 24 hours (3600s default exp + 82800s portal session extension) when browser
# third-party cookie / FedCM restrictions suppress silent background One Tap renewal,
# while still immediately revoking any token issued before `session_guard.get_last_signout_epoch`.
PORTAL_SESSION_CLOCK_SKEW_SEC = 82800

class AdminStatusResponse(BaseModel):
    is_admin: bool

def get_current_user_email(
    authorization: Optional[str] = Header(None),
    x_goog_authenticated_user_email: Optional[str] = Header(None),
    x_goog_iap_jwt_assertion: Optional[str] = Header(None)
) -> str:
    if authorization and authorization.startswith("Bearer "):
        token = authorization.split("Bearer ")[-1]
        try:
            config = config_service.get_tenant_config()
            audience = config.google_client_id if config.google_client_id else None
            try:
                id_info = id_token.verify_oauth2_token(token, _GOOGLE_AUTH_REQUEST, audience=audience)
            except Exception as first_err:
                if "Token expired" in str(first_err):
                    id_info = id_token.verify_oauth2_token(
                        token,
                        _GOOGLE_AUTH_REQUEST,
                        audience=audience,
                        clock_skew_in_seconds=PORTAL_SESSION_CLOCK_SKEW_SEC,
                    )
                else:
                    raise
            if id_info.get("email_verified") is False:
                raise HTTPException(status_code=401, detail="Google account email is not verified.")
            email = id_info.get("email")
            if email:
                try:
                    from backend.routes.session_watch import session_guard

                    token_iat = float(id_info.get("iat") or 0.0)
                    last_signout = session_guard.get_last_signout_epoch(email)
                    if token_iat > 0.0 and last_signout > 0.0 and token_iat <= (last_signout + 2.0):
                        raise HTTPException(
                            status_code=401,
                            detail="Session invalidated by Device Trust Session Watch (users.signOut). Please sign in from an approved device.",
                        )
                except HTTPException:
                    raise
                except Exception:
                    pass
                return email
        except HTTPException:
            raise
        except Exception as e:
            print(f"Google ID token validation failed: {e}")

    if x_goog_iap_jwt_assertion:
        try:
            iap_audience = os.getenv("IAP_AUDIENCE") or None
            iap_info = id_token.verify_token(
                x_goog_iap_jwt_assertion,
                _GOOGLE_AUTH_REQUEST,
                audience=iap_audience,
                certs_url="https://www.gstatic.com/iap/verify/public_key",
            )
            iap_email = iap_info.get("email")
            if iap_email:
                return iap_email
        except Exception as e:
            print(f"IAP JWT assertion validation failed: {e}")
    elif x_goog_authenticated_user_email:
        if os.getenv("TRUST_IAP_HEADERS", "false").lower() == "true":
            if ":" in x_goog_authenticated_user_email:
                return x_goog_authenticated_user_email.split(":")[-1]
            return x_goog_authenticated_user_email
        else:
            print("WARNING [admin.py]: Ignored X-Goog-Authenticated-User-Email because X-Goog-Iap-Jwt-Assertion header was missing and TRUST_IAP_HEADERS is not set.")

    raise HTTPException(status_code=401, detail="Authentication required: Invalid or missing Google ID token.")

@router.get("/status", response_model=AdminStatusResponse)
def check_admin_status(user_email: str = Depends(get_current_user_email)):
    """Returns whether the requesting user holds Workspace Admin privileges or is listed in portal_admins."""
    config = config_service.get_tenant_config()
    is_admin = directory_service.verify_user_is_admin(user_email, portal_admins=config.portal_admins)
    return AdminStatusResponse(is_admin=is_admin)

@router.get("/config", response_model=TenantConfig)
def get_config(user_email: str = Depends(get_current_user_email)):
    config = config_service.get_tenant_config()
    if not directory_service.verify_user_is_admin(user_email, portal_admins=config.portal_admins):
        raise HTTPException(status_code=403, detail=f"Access denied: Workspace Admin privileges required for {user_email}")
    return config

@router.post("/config")
def update_config(config: TenantConfig, user_email: str = Depends(get_current_user_email)):
    current_config = config_service.get_tenant_config()
    if not directory_service.verify_user_is_admin(user_email, portal_admins=current_config.portal_admins):
        raise HTTPException(status_code=403, detail=f"Access denied: Workspace Admin privileges required for {user_email}")
    
    success = config_service.update_tenant_config(config)
    if not success:
        raise HTTPException(status_code=500, detail="Failed to update configuration")
    return {"status": "SUCCESS", "message": "Configuration updated successfully"}


@router.get("/directory-metadata")
def get_directory_metadata(user_email: str = Depends(get_current_user_email)):
    """Returns the hierarchical Organizational Unit (OU) tree and Google Groups for the Admin Console OU Tree selector."""
    config = config_service.get_tenant_config()
    if not directory_service.verify_user_is_admin(user_email, portal_admins=config.portal_admins):
        raise HTTPException(status_code=403, detail=f"Access denied: Workspace Admin privileges required for {user_email}")

    configured_ous = list(
        {
            *(config.session_watch_target_ous or []),
            *(getattr(config, "cookie_threat_target_ous", []) or []),
            *(config.network_approval_allowed_ous or []),
            *(config.chaining_allowed_ous or []),
            *(config.chaining_denied_ous or []),
            *(config.session_guard_exempt_ous or []),
        }
    )
    configured_groups: list[str] = []
    for g in (
        *(config.session_watch_target_groups or []),
        *(getattr(config, "cookie_threat_target_groups", []) or []),
        *(config.network_approval_allowed_groups or []),
        *(config.chaining_allowed_groups or []),
        *(config.chaining_denied_groups or []),
        *(config.session_guard_exempt_groups or []),
    ):
        gc = (g or "").strip().lower()
        if gc and gc not in configured_groups:
            configured_groups.append(gc)
    return directory_service.list_domain_ous_and_groups(
        customer_id=config.customer_id or "customers/my_customer",
        configured_ous=configured_ous,
        configured_groups=configured_groups,
    )
