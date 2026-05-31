import logging

from fastapi import FastAPI

from app.routers.detect import router

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

app = FastAPI(
    title="Sensitive Info Detection Service",
    description="基于 Pattern Matching + NER 的敏感信息检测微服务，支持 API Key、密码、身份证号等检测、脱敏与修复建议",
    version="1.0.0",
)

app.include_router(router)


@app.on_event("startup")
async def startup():
    logger.info("Sensitive Info Detection Service starting up...")
    from app.engines.ner_engine import _load_model
    _load_model()
    logger.info("spaCy NER model pre-loaded")
