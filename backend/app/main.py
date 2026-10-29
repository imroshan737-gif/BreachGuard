from fastapi import FastAPI

app = FastAPI(title="BreachGuard")

@app.get("/health")
def health():
    return {"status": "ok"}