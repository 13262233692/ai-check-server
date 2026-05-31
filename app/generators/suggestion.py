from app.models import DetectionItem

TYPE_SUGGESTIONS: dict[str, list[str]] = {
    "api_key": [
        "将 API Key 存储在环境变量或密钥管理服务中，不要硬编码在代码里",
        "使用 .env 文件管理密钥，并将 .env 加入 .gitignore",
        "考虑使用 AWS Secrets Manager / HashiCorp Vault 等密钥管理工具",
        "如果已泄露，立即轮换（rotate）该 API Key",
    ],
    "password": [
        "不要在代码中明文存储密码，使用环境变量或配置文件",
        "使用 bcrypt/argon2 等算法对密码进行哈希处理",
        "考虑使用密钥管理服务存储密码",
        "如果已提交到版本库，立即更改密码并清理 Git 历史",
    ],
    "id_card": [
        "身份证号属于个人敏感信息（PII），应加密存储",
        "遵循《个人信息保护法》和 GDPR 等法规要求",
        "展示时仅显示前2位和后2位，其余用 * 替代",
        "传输时必须使用 TLS 加密通道",
    ],
    "phone_number": [
        "手机号属于个人敏感信息，应脱敏后存储和展示",
        "展示时仅显示前3位和后4位，中间用 **** 替代",
        "收集手机号前须获得用户明确同意",
    ],
    "email": [
        "邮箱地址属于个人可识别信息（PII）",
        "展示时对用户名部分进行脱敏，如 j***@example.com",
        "确保符合隐私法规要求（GDPR/PIPL）",
    ],
    "credit_card": [
        "信用卡号属于高度敏感的金融信息",
        "必须符合 PCI DSS 合规要求，禁止明文存储完整卡号",
        "展示时仅保留后4位，其余用 * 替代",
        "使用支付网关的 tokenization 功能替代存储真实卡号",
    ],
    "private_key": [
        "私钥绝不应出现在代码或配置文件中",
        "使用密钥管理服务（如 KMS）管理私钥",
        "如果已泄露，立即吊销并重新生成密钥对",
        "确保 .pem / .key 文件在 .gitignore 中",
    ],
    "token": [
        "JWT Token 不应硬编码在代码中",
        "设置合理的 Token 过期时间",
        "使用 HttpOnly + Secure Cookie 存储 Token",
        "如果 Token 泄露，立即撤销并重新签发",
    ],
    "ip_address": [
        "内网 IP 地址可能暴露网络拓扑信息",
        "考虑是否需要在代码中硬编码 IP，改用域名或服务发现",
        "生产环境 IP 不要出现在代码仓库中",
    ],
    "connection_string": [
        "数据库连接字符串不应硬编码在代码中",
        "使用环境变量或密钥管理服务存储连接信息",
        "从连接字符串中移除明文密码，改用认证代理或 IAM 角色",
        "确保连接字符串不进入版本控制系统",
    ],
    "person_name": [
        "姓名属于个人敏感信息（PII）",
        "存储和展示时应进行脱敏处理",
        "遵循最小必要原则收集个人信息",
    ],
    "organization": [
        "组织名称可能涉及商业敏感信息",
        "评估是否需要在代码中引用特定组织名称",
    ],
    "location": [
        "位置信息结合其他数据可能定位个人",
        "存储位置数据时需获得用户授权",
    ],
    "financial": [
        "金融数据属于高度敏感信息",
        "必须加密存储，限制访问权限",
        "遵循金融行业合规要求（PCI DSS 等）",
    ],
}


def generate_suggestions(detections: list[DetectionItem]) -> list[str]:
    seen_types: set[str] = set()
    suggestions: list[str] = []
    for det in detections:
        if det.type in seen_types:
            continue
        seen_types.add(det.type)
        type_suggestions = TYPE_SUGGESTIONS.get(det.type, [])
        if type_suggestions:
            header = f"[{det.type.upper()}]"
            suggestions.append(header)
            for idx, sug in enumerate(type_suggestions, 1):
                suggestions.append(f"  {idx}. {sug}")
    return suggestions
