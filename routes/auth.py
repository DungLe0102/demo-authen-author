from datetime import datetime, timedelta
from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.security import OAuth2PasswordRequestForm
from sqlalchemy.orm import Session

from database import get_db
from models.user import User
from schemas.user import UserCreate, UserResponse
from schemas.auth import Token, VerifyOTP, ForgotPassword, ResetPassword, RefreshTokenReq
from services.auth import get_password_hash, verify_password, generate_otp, create_access_token, create_refresh_token, verify_refresh_token, ACCESS_TOKEN_EXPIRE_MINUTES, REFRESH_TOKEN_EXPIRE_DAYS
from services.email import send_otp_email, send_reset_password_email

router = APIRouter(tags=["Authentication"])

@router.post("/register", response_model=UserResponse)
def register(user: UserCreate, db: Session = Depends(get_db)):
    db_user = db.query(User).filter((User.username == user.username) | (User.email == user.email)).first()
    if db_user:
        raise HTTPException(status_code=400, detail="Tên đăng nhập hoặc email đã tồn tại")
    
    hashed_password = get_password_hash(user.password)
    new_user = User(
        username=user.username,
        email=user.email,
        hashed_password=hashed_password,
        role=user.role,
        department=user.department,
        clearance_level=user.clearance_level,
        two_fa_enabled=True
    )
    db.add(new_user)
    db.commit()
    db.refresh(new_user)
    return new_user

@router.post("/login")
async def login_for_access_token(form_data: OAuth2PasswordRequestForm = Depends(), db: Session = Depends(get_db)):
    user = db.query(User).filter(User.username == form_data.username).first()
    if not user or not verify_password(form_data.password, user.hashed_password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Sai tên đăng nhập hoặc mật khẩu",
            headers={"WWW-Authenticate": "Bearer"},
        )
    
    if user.two_fa_enabled:
        otp = generate_otp()
        user.current_otp = otp
        user.otp_expiry = datetime.utcnow() + timedelta(minutes=5)
        db.commit()
        
        try:
            await send_otp_email(user.email, otp)
        except Exception as e:
            raise HTTPException(status_code=500, detail=f"Lỗi khi gửi email OTP: {e}")
            
        return {"message": "OTP đã được gửi đến email của bạn. Vui lòng xác thực ở endpoint /verify-otp", "username": user.username}
    
    access_token_expires = timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    access_token = create_access_token(
        data={"sub": user.username, "role": user.role}, expires_delta=access_token_expires
    )
    refresh_token_expires = timedelta(days=REFRESH_TOKEN_EXPIRE_DAYS)
    refresh_token = create_refresh_token(
        data={"sub": user.username, "role": user.role}, expires_delta=refresh_token_expires
    )
    return {"access_token": access_token, "refresh_token": refresh_token, "token_type": "bearer"}

@router.post("/verify-otp", response_model=Token)
def verify_otp(otp_data: VerifyOTP, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.username == otp_data.username).first()
    if not user:
        raise HTTPException(status_code=404, detail="Không tìm thấy người dùng")
        
    if not user.current_otp or user.current_otp != otp_data.otp:
        raise HTTPException(status_code=400, detail="Mã OTP không hợp lệ")
        
    if user.otp_expiry < datetime.utcnow():
        raise HTTPException(status_code=400, detail="Mã OTP đã hết hạn")
        
    user.current_otp = None
    user.otp_expiry = None
    db.commit()
    
    access_token_expires = timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    access_token = create_access_token(
        data={"sub": user.username, "role": user.role}, expires_delta=access_token_expires
    )
    refresh_token_expires = timedelta(days=REFRESH_TOKEN_EXPIRE_DAYS)
    refresh_token = create_refresh_token(
        data={"sub": user.username, "role": user.role}, expires_delta=refresh_token_expires
    )
    return {"access_token": access_token, "refresh_token": refresh_token, "token_type": "bearer"}

@router.post("/refresh-token", response_model=Token)
def refresh_token(req: RefreshTokenReq, db: Session = Depends(get_db)):
    username = verify_refresh_token(req.refresh_token)
    if not username:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Refresh token không hợp lệ hoặc đã hết hạn")
        
    user = db.query(User).filter(User.username == username).first()
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User không tồn tại")
        
    access_token_expires = timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    access_token = create_access_token(
        data={"sub": user.username, "role": user.role}, expires_delta=access_token_expires
    )
    refresh_token_expires = timedelta(days=REFRESH_TOKEN_EXPIRE_DAYS)
    new_refresh_token = create_refresh_token(
        data={"sub": user.username, "role": user.role}, expires_delta=refresh_token_expires
    )
    
    return {"access_token": access_token, "refresh_token": new_refresh_token, "token_type": "bearer"}

@router.post("/forgot-password")
async def forgot_password(req: ForgotPassword, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.email == req.email).first()
    if not user:
        return {"message": "Nếu email tồn tại trong hệ thống, mã OTP khôi phục đã được gửi."}
    
    otp = generate_otp()
    user.reset_password_otp = otp
    user.reset_password_otp_expiry = datetime.utcnow() + timedelta(minutes=15)
    db.commit()
    
    try:
        await send_reset_password_email(user.email, otp)
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Lỗi khi gửi email: {e}")
        
    return {"message": "Nếu email tồn tại trong hệ thống, mã OTP khôi phục đã được gửi."}

@router.post("/reset-password")
def reset_password(req: ResetPassword, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.email == req.email).first()
    if not user:
        raise HTTPException(status_code=400, detail="Thông tin không hợp lệ")
        
    if not user.reset_password_otp or user.reset_password_otp != req.otp:
        raise HTTPException(status_code=400, detail="Mã OTP không hợp lệ")
        
    if user.reset_password_otp_expiry < datetime.utcnow():
        raise HTTPException(status_code=400, detail="Mã OTP đã hết hạn")
        
    user.hashed_password = get_password_hash(req.new_password)
    user.reset_password_otp = None
    user.reset_password_otp_expiry = None
    db.commit()
    
    return {"message": "Mật khẩu đã được cập nhật thành công"}
