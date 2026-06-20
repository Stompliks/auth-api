from fastapi import FastAPI, HTTPException, Depends
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from pydantic import BaseModel
from passlib.context import CryptContext
from jose import JWTError, jwt
from datetime import datetime, timedelta

app = FastAPI()

# Настройки токена
SECRET_KEY = "мой_секретный_ключ_123"
ALGORITHM = "HS256"
TOKEN_EXPIRE_MINUTES = 30

# Хеширование паролей
pwd_context = CryptContext(schemes=["sha256_crypt"], deprecated="auto")
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="login")

# Временная база пользователей
users_db = {}

class User(BaseModel):
    username: str
    password: str

def create_token(username: str):
    expire = datetime.utcnow() + timedelta(minutes=TOKEN_EXPIRE_MINUTES)
    return jwt.encode({"sub": username, "exp": expire}, SECRET_KEY, algorithm=ALGORITHM)

@app.post("/register")
def register(user: User):
    if user.username in users_db:
        raise HTTPException(status_code=400, detail="Пользователь уже существует")
    users_db[user.username] = pwd_context.hash(user.password)
    return {"message": f"Пользователь {user.username} зарегистрирован!"}

@app.post("/login")
def login(form: OAuth2PasswordRequestForm = Depends()):
    if form.username not in users_db:
        raise HTTPException(status_code=400, detail="Пользователь не найден")
    if not pwd_context.verify(form.password, users_db[form.username]):
        raise HTTPException(status_code=400, detail="Неверный пароль")
    token = create_token(form.username)
    return {"access_token": token, "token_type": "bearer"}

@app.get("/me")
def get_me(token: str = Depends(oauth2_scheme)):
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username = payload.get("sub")
        return {"username": username}
    except JWTError:
        raise HTTPException(status_code=401, detail="Неверный токен")