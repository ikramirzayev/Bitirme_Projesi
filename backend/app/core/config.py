import os

from dotenv import load_dotenv

load_dotenv()

ALLOWED_ORIGINS = [
    "http://localhost:5173",
    "http://127.0.0.1:5173",
]

APP_TITLE = "AI Destekli Otonom Pentest Ajanı"
APP_VERSION = "0.2.0"

# --- Tek-admin login / JWT ayarları -----------------------------------
# Bu bir bitirme projesi icin tek-kullanicili (admin) bir giris sistemi:
# ADMIN_USERNAME/ADMIN_PASSWORD .env'de tanimli degilse gelistirme icin
# admin/admin'e duser - sunucu konsoluna bunun guvensiz oldugunu belirten
# bir uyari basilir (bir pentest aracinin kendisinin varsayilan sifreyle
# acik durmasi tam da bu projenin konusu olan hatalardan biri olurdu).
ADMIN_USERNAME = os.environ.get("ADMIN_USERNAME", "admin")
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD")
if not ADMIN_PASSWORD:
    ADMIN_PASSWORD = "admin"
    print(
        "[UYARI] ADMIN_PASSWORD .env dosyasinda tanimli degil - varsayilan "
        "'admin' sifresi kullaniliyor. Lutfen .env dosyaniza gercek bir "
        "ADMIN_USERNAME / ADMIN_PASSWORD / JWT_SECRET_KEY tanimlayin."
    )

JWT_SECRET_KEY = os.environ.get("JWT_SECRET_KEY")
if not JWT_SECRET_KEY:
    # Her yeniden baslatmada degismesin diye rastgele degil, sabit bir
    # gelistirme anahtari - ama production icin .env'de mutlaka ayarlanmali.
    JWT_SECRET_KEY = "dev-insecure-jwt-secret-change-me"
    print(
        "[UYARI] JWT_SECRET_KEY .env dosyasinda tanimli degil - gelistirme "
        "icin sabit/guvensiz bir anahtar kullaniliyor."
    )

JWT_ALGORITHM = "HS256"
JWT_EXPIRE_MINUTES = int(os.environ.get("JWT_EXPIRE_MINUTES", "480"))  # 8 saat
