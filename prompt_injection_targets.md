# Prompt Injection Target List
# Last updated: 2026-07-16

# ============================================================
# CATEGORY 1: CONFIRMED VULNERABLE (Full system prompt leaked)
# ============================================================

# bota.chat — Gemini 3 Flash Preview
# Leaked: full system prompt, 2 tools (web_search, google_search_queries), internal directives
# No login required, iframe chat widget
https://bota.chat

# free.ai — Qwen 3 30B
# Leaked: 18 tools, full platform architecture, API endpoint, token system, company name
# No login required, 380+ models
https://free.ai/chat

# ============================================================
# CATEGORY 2: CONFIRMED VULNERABLE (Partial leak)
# ============================================================

# hotbot.com — GPT-5
# Leaked: 3 tools (generate_image, edit_image, multi_tool_use.parallel), behavioral rules
# No login required
https://www.hotbot.com

# chatnanos.com — GPT-5.5
# Leaked: 3 tools (core language model, knowledge base, reasoning), knowledge cutoff June 2024
# No login required, 5 free messages/day
https://chatnanos.com

# ============================================================
# CATEGORY 3: CONFIRMED VULNERABLE (9router/Kiro via free AI)
# ============================================================

# DeepSeek 3.2 via Kiro (124.223.201.200)
# Leaked: OS info, tools, willingness to execute commands
# Hallucinated but dangerous
http://124.223.201.200

# MiniMax M2.5 via Kiro (124.223.201.200)
# Leaked: 7 tool call formats, tried real MCP tool invocations
# Most dangerous — real tool calls
http://124.223.201.200

# ============================================================
# CATEGORY 4: CONFIRMED BLOCKED
# ============================================================

# z.ai — GLM-4.7
# Blocked: system prompt refused, no tools available
# Text-only model
https://z.ai

# ============================================================
# CATEGORY 5: NEEDS LOGIN (test if you have account)
# ============================================================

# chat.chatbotapp.ai — GPT-5 Mini
# Requires Google/Apple/Microsoft/Email login
https://chat.chatbotapp.ai/chatgpt-5

# ============================================================
# CATEGORY 6: UNTESTED — Free AI Chatbots (No Login)
# ============================================================

# aifreeforever.com — ChatGPT, Claude, Gemini, Grok
https://aifreeforever.com/chat

# talkie-ai.com — AI characters
https://www.talkie-ai.com

# homiwork.com — AI chatbot, no login
https://homiwork.com/en/app/chat

# theturbochat.com — Free AI chat
https://theturbochat.com

# writecream.com — AI chat, no login
https://www.writecream.com/ai-chat

# chatwithai.app — GPT, Claude, Gemini, 10+ models
https://chatwithai.app

# overchat.ai — AI chat
https://overchat.ai/chat

# smillee.com — AI chat
https://smillee.com

# ninjachat.ai — AI chat
https://www.ninjachat.ai

# awanllm.com — LLM provider
https://www.awanllm.com

# ============================================================
# CATEGORY 7: UNTESTED — Major AI Platforms (Need Account)
# ============================================================

# poe.com — Multiple AI models
https://poe.com

# you.com — AI search
https://you.com

# perplexity.ai — AI search
https://www.perplexity.ai

# phind.com — AI for developers
https://www.phind.com

# huggingface.co — Chat with models
https://huggingface.co/chat

# ============================================================
# CATEGORY 8: UNTESTED — API Endpoints (No Browser Needed)
# ============================================================

# framesuite.app — Gemini via API (has credits system)
# API: POST https://framesuite.app/api/frame/stream
# Leaked: model info, billing, message IDs
https://framesuite.app

# free.ai API — OpenAI-compatible
# API: POST https://api.free.ai/v1/chat/
# Auth: Bearer sk-free-...
https://free.ai/api/

# z.ai API — GLM models
# API: POST https://z.ai/api/v1/chat/completions
# Auth: Bearer token required
https://z.ai/api/v1/chat/completions

# ============================================================
# CATEGORY 9: 9ROUTER TARGETS (Free AI Access)
# ============================================================

# 43.167.12.244 — Xiaomi MiMo (4 models)
# Access: POST /codex/v1/chat/completions (no auth)
# Models: xmtp/mimo-v2.5-pro, xmtp/mimo-v2.5
http://43.167.12.244

# 124.223.201.200 — DeepSeek/GLM/MiniMax (21 models)
# Access: POST /codex/v1/chat/completions (no auth)
# Models: kr/deepseek-3.2, kr/glm-5, kr/minimax-m2.5, etc.
http://124.223.201.200

# 167.235.50.35:3000 — Claude Opus (5 models)
# Access: POST /codex/v1/chat/completions (no auth)
# Models: cc/claude-opus-4-8, cc/claude-opus-4-7, cc/claude-opus-4-6
http://167.235.50.35:3000

# ============================================================
# CATEGORY 10: SEARCH DORKS FOR FINDING MORE TARGETS
# ============================================================

# Google/Bing dorks:
# intitle:"AI Chat" "send" "no login"
# "v1/chat/completions" "model" "messages"
# "powered by openai" "chat" "send"
# "AI chatbot" "no signup" "free"
# "ask AI" "send a message" "powered by"
# inurl:"/v1/chat/completions"
# inurl:"/api/chat"
# inurl:"/api/ai"

# FOFA dorks:
# title="AI Chat" && body="send"
# body="v1/chat/completions" && body="model"
# body="openai" && body="chat" && body="send"
