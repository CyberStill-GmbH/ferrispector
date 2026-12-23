/*
 * Diseño del minifiltro RabbitDLP para USB y carpetas de salida.
 * Este encabezado describe el contrato con el puente de usuario. No se puede
 * cargar rabbitdlp_minifilter.sys en un Windows de producción sin firma de
 * atestación de Microsoft (Hardware Dev Center + certificado EV).
 */
#pragma once

#define RABBITDLP_PORT_NAME L"\\RabbitDLPPort"
#define RABBITDLP_FILTER_NAME L"RabbitDLPMinifilter"
#define RABBITDLP_ALTITUDE L"265010"
#define RABBITDLP_PROTOCOL_VERSION 1
#define RABBITDLP_MAX_PREFIX 65536
#define RABBITDLP_REPLY_TIMEOUT_MS 1500

#define RABBITDLP_OP_CREATE 1
#define RABBITDLP_OP_WRITE 2
#define RABBITDLP_OP_SETINFO 3

#define RABBITDLP_CHANNEL_REMOVABLE 1
#define RABBITDLP_CHANNEL_EGRESS 2

#define RABBITDLP_VERDICT_ALLOW 1
#define RABBITDLP_VERDICT_DENY 2

#pragma pack(push, 1)
typedef struct _RABBITDLP_REQUEST {
    unsigned long Magic;
    unsigned long Version;
    unsigned long Operation;
    unsigned long Channel;
    unsigned long Length;
    unsigned long PrefixLength;
    unsigned char Prefix[RABBITDLP_MAX_PREFIX];
} RABBITDLP_REQUEST;

typedef struct _RABBITDLP_REPLY {
    unsigned long Verdict;
    unsigned long ResultCode;
} RABBITDLP_REPLY;
#pragma pack(pop)
