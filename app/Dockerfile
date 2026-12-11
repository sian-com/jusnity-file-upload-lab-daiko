FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY main.py make_manifest.py ./
COPY static ./static
COPY templates ./templates

# 基準値はビルド時に1回だけ作る。/app は root 所有・書き込み不可、アプリは非 root で動かす。
# アップロードの保存先は公開ディレクトリの外（/data/uploads）で、アプリの利用者だけが書ける。
RUN python3 make_manifest.py \
 && useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin labapp \
 && mkdir -p /data/uploads \
 && chown labapp:labapp /data/uploads \
 && chmod 0750 /data/uploads \
 && chmod -R a-w /app

USER 10001
EXPOSE 8000
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
