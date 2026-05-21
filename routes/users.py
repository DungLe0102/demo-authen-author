from fastapi import APIRouter, Depends
from models.user import User
from schemas.user import UserResponse
from services.auth import get_current_user, require_role

router = APIRouter(prefix="/users", tags=["Users (RBAC Demo)"])

@router.get("/me", response_model=UserResponse)
def read_users_me(current_user: User = Depends(get_current_user)):
    return current_user

@router.get("/admin-only")
def admin_dashboard(current_user: User = Depends(require_role("admin"))):
    return {"message": f"Chào mừng Quản trị viên (Admin) {current_user.username}!"}

@router.get("/user-only")
def user_dashboard(current_user: User = Depends(require_role("user"))):
    return {"message": f"Chào mừng Người dùng (User) {current_user.username}!"}
