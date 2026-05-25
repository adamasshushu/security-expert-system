"""
LLM 适配器 — 支持本地 Ollama + 云端 API (OpenAI 兼容)
"""
import json
import httpx
from typing import Optional, AsyncGenerator, List, Dict, Any
from app.config import settings


class LLMAdapter:
    """统一的 LLM 调用接口"""

    def __init__(self):
        self.provider = None
        self.model = None
        self.base_url = None
        self.api_key = None
        self._load_config()

    def _load_config(self):
        """从环境变量加载当前配置"""
        self.provider = settings.AI_PROVIDER  # ollama / cloud
        if self.provider == "ollama":
            self.base_url = settings.OLLAMA_BASE_URL
            self.model = settings.OLLAMA_MODEL
        elif self.provider == "cloud":
            self.base_url = settings.CLOUD_AI_BASE_URL
            self.model = settings.CLOUD_AI_MODEL
            self.api_key = settings.CLOUD_AI_API_KEY

    def reload(self, provider: str, base_url: str, model: str, api_key: str = ""):
        """运行时切换配置"""
        self.provider = provider
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.api_key = api_key

    # ========== Ollama ==========

    async def ollama_list_models(self) -> List[Dict]:
        """列出已安装的 Ollama 模型"""
        if not self.base_url:
            return []
        try:
            async with httpx.AsyncClient(timeout=10) as client:
                r = await client.get(f"{self.base_url}/api/tags")
                r.raise_for_status()
                models = r.json().get("models", [])
                return [
                    {
                        "name": m["name"],
                        "size": m.get("size", 0),
                        "modified": m.get("modified_at", ""),
                        "family": m.get("details", {}).get("family", ""),
                    }
                    for m in models
                ]
        except Exception as e:
            return [{"error": str(e)}]

    async def ollama_pull_model(self, model_name: str) -> AsyncGenerator[str, None]:
        """拉取模型 (stream progress)"""
        async with httpx.AsyncClient(timeout=600) as client:
            async with client.stream(
                "POST",
                f"{self.base_url}/api/pull",
                json={"name": model_name, "stream": True},
            ) as r:
                r.raise_for_status()
                async for line in r.aiter_lines():
                    if line:
                        yield line

    async def ollama_check_health(self) -> bool:
        """检查 Ollama 是否运行"""
        try:
            async with httpx.AsyncClient(timeout=5) as client:
                r = await client.get(f"{self.base_url}/api/tags")
                return r.status_code == 200
        except Exception:
            return False

    # ========== Chat (统一接口) ==========

    async def chat(
        self,
        messages: List[Dict[str, str]],
        temperature: float = 0.7,
        max_tokens: int = 2048,
        stream: bool = False,
    ) -> Dict:
        """调用 LLM 聊天"""
        if self.provider == "ollama":
            return await self._chat_ollama(messages, temperature, max_tokens, stream)
        else:
            return await self._chat_openai_compat(messages, temperature, max_tokens, stream)

    async def _chat_ollama(
        self, messages, temperature, max_tokens, stream
    ) -> Dict:
        async with httpx.AsyncClient(timeout=120) as client:
            r = await client.post(
                f"{self.base_url}/api/chat",
                json={
                    "model": self.model,
                    "messages": messages,
                    "stream": False,
                    "options": {
                        "temperature": temperature,
                        "num_predict": max_tokens,
                    },
                },
            )
            r.raise_for_status()
            data = r.json()
            return {
                "content": data["message"]["content"],
                "model": data.get("model", self.model),
                "usage": {
                    "prompt_tokens": data.get("prompt_eval_count", 0),
                    "completion_tokens": data.get("eval_count", 0),
                },
            }

    async def _chat_openai_compat(
        self, messages, temperature, max_tokens, stream
    ) -> Dict:
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"

        async with httpx.AsyncClient(timeout=120) as client:
            r = await client.post(
                f"{self.base_url}/chat/completions",
                headers=headers,
                json={
                    "model": self.model,
                    "messages": messages,
                    "temperature": temperature,
                    "max_tokens": max_tokens,
                    "stream": False,
                },
            )
            r.raise_for_status()
            data = r.json()
            choice = data["choices"][0]
            return {
                "content": choice["message"]["content"],
                "model": data.get("model", self.model),
                "usage": {
                    "prompt_tokens": data.get("usage", {}).get("prompt_tokens", 0),
                    "completion_tokens": data.get("usage", {}).get("completion_tokens", 0),
                },
            }


# 全局单例
llm = LLMAdapter()
