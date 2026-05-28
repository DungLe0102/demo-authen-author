from fastapi import APIRouter, Depends
from models.user import User
from schemas.user import UserResponse
from services.auth import get_current_user, require_role, require_abac

router = APIRouter(prefix="/users", tags=["Users (MFA & ABAC Demo)"])

@router.get("/me", response_model=UserResponse)
def read_users_me(current_user: User = Depends(get_current_user)):
    return current_user

@router.get("/admin-only")
def admin_dashboard(current_user: User = Depends(require_role("admin"))):
    return {"message": f"Chào mừng Quản trị viên (Admin) {current_user.username}!"}

@router.get("/user-only")
def user_dashboard(current_user: User = Depends(require_role("user"))):
    return {"message": f"Chào mừng Người dùng (User) {current_user.username}!"}

@router.get("/it-department")
def it_department_only(current_user: User = Depends(require_abac(required_department="IT"))):
    return {"message": f"Chào mừng nhân viên IT: {current_user.username}!"}

@router.get("/high-clearance")
def high_clearance_only(current_user: User = Depends(require_abac(min_clearance_level=3))):
    return {"message": f"Dữ liệu tuyệt mật. Chào mừng {current_user.username} (Clearance Level: {current_user.clearance_level})"}

@router.get("/it-high-clearance")
def it_high_clearance_only(current_user: User = Depends(require_abac(required_department="IT", min_clearance_level=3))):
    return {"message": f"Dữ liệu tuyệt mật của phòng IT. Chào mừng {current_user.username}!"}
