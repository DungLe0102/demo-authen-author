from sqlalchemy import Column, Integer, String, Boolean, DateTime
from database import Base

class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String, unique=True, index=True)
    email = Column(String, unique=True, index=True)
    hashed_password = Column(String)
    role = Column(String, default="user") # 'admin' or 'user'
    
    # ABAC fields
    department = Column(String, default="General") # e.g. IT, HR, Sales
    clearance_level = Column(Integer, default=1) # e.g. 1 (Low), 2 (Medium), 3 (High)
    
    # 2FA fields
    two_fa_enabled = Column(Boolean, default=False)
    current_otp = Column(String, nullable=True)
    otp_expiry = Column(DateTime, nullable=True)
    
    # Password reset fields
    reset_password_otp = Column(String, nullable=True)
    reset_password_otp_expiry = Column(DateTime, nullable=True)
