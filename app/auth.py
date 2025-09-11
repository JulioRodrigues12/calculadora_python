# app/auth.py
from .database import usuarios
from passlib.context import CryptContext
from datetime import datetime, timedelta
from .config import SECRET_KEY, ALGORITHM
from jose import jwt, JWTError
from fastapi import HTTPException
from bson import ObjectId


pwd_context = CryptContext(schemes=['bcrypt'], deprecated="auto")

def get_usuario(username: str):
    return usuarios.find_one({"username":username})

def gerar_hash(password: str):
    return pwd_context.hash(password)

def verificar_senha(password: str, hash: str):
    return pwd_context.verify(password, hash)

def autenticar_usuario(username: str, password: str):
    usuario = get_usuario(username)
    if not usuario:
        return False

    if not verificar_senha(password, usuario["password"]):
        return False
    
    return usuario


def criar_token(data: dict, expires_delta: timedelta):
    to_encode = data.copy()
    expire = datetime.utcnow() + (expires_delta)
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)


async def get_usuario_atual(token: str):
    credenciais_exception = HTTPException(
        status_code=401,
        detail='Credenciais Inválidas',
        headers={"WWW-Authenticate":"Bearer"}
    )

    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username: str = payload.get("sub")
        if username is None:
            raise credenciais_exception
    except JWTError:
        raise credenciais_exception

    usuario = get_usuario(username)
    if usuario is None:
        raise credenciais_exception

    return usuario

def listar_usuarios(username:str):
    return usuarios.find({"username":username})

def deletar_usuario(user_id: str):
    try:
        object_id = ObjectId(user_id)
    except:
        raise HTTPException(status_code=400, detail="ID inválido")

    userData = usuarios.find_one({"_id": object_id})
    if not userData:
        raise HTTPException(status_code=404, detail="Usuário não encontrado")

    usuarios.delete_one({"_id": object_id})
    return {"mensagem": f"Usuário com id '{user_id}' deletado com sucesso!"}


def atualizar_usuario(user_id: str, dados_novos: dict):
    try:
        object_id = ObjectId(user_id)
    except:
        raise HTTPException(status_code=400, detail="ID inválido")

    usuario_existente = usuarios.find_one({"_id": object_id})
    if not usuario_existente:
        raise HTTPException(status_code=404, detail="Usuário não encontrado")

    atualizacoes = {}

    for key, value in dados_novos.items():
        if key == "username":
            continue
        if key == "password":
            value = gerar_hash(value)
        atualizacoes[key] = value

    if atualizacoes:
        usuarios.update_one({"_id": object_id}, {"$set": atualizacoes})

    return {"mensagem": f"Usuário com id '{user_id}' atualizado com sucesso!"}
