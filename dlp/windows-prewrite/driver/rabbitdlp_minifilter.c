/*
 * Diseño del minifiltro de sistema de archivos para el canal de salida de Windows.
 *
 * Punto de denegación: IRP_MJ_WRITE en preoperación. El callback ve WriteBuffer
 * o el MDL antes de que el sistema de archivos guarde los bytes. Si el puente
 * responde DENY, se completa el IRP con STATUS_ACCESS_DENIED y el destino no
 * recibe esos bytes.
 *
 * IRP_MJ_CREATE puede negar una apertura con escritura, pero en ese momento el
 * contenido nuevo aún no existe. IRP_MJ_SET_INFORMATION cubre un rename hacia
 * USB o una carpeta de salida cuando el origen ya está clasificado.
 *
 * Sin firma de atestación este .sys no se carga en Windows 10/11 de producción
 * (Secure Boot, HVCI). El modo de prueba (testsigning) no es un camino de flota.
 * Si el puerto de usuario no responde a tiempo, se permite la escritura
 * (fail-open) y el cifrado posterior al cierre queda como respaldo.
 */
#include "rabbitdlp_minifilter.h"

/* Las cabeceras fltKernel.h solo existen con el WDK. El diseño se revisa aquí;
 * la compilación del .sys queda fuera de este cambio porque no hay firma. */

static unsigned long g_Mode; /* 0=off, 1=audit, 2=block. El puente aplica la política. */
static int g_PortConnected;

static int RabbitDLPIsTargetChannel(unsigned long channel)
{
    return channel == RABBITDLP_CHANNEL_REMOVABLE || channel == RABBITDLP_CHANNEL_EGRESS;
}

/*
 * Pregunta al puente de usuario. El mensaje lleva el prefijo del búfer, no una
 * ruta ni el contenido completo. Si el puerto está caído o vence el plazo, se
 * permite la operación para no congelar Explorer.
 */
static unsigned long RabbitDLPAskUser(unsigned long operation, unsigned long channel,
                                      const unsigned char *prefix, unsigned long prefix_length)
{
    (void)operation;
    (void)prefix;
    (void)prefix_length;
    if (!g_PortConnected || g_Mode == 0) {
        return RABBITDLP_VERDICT_ALLOW;
    }
    if (!RabbitDLPIsTargetChannel(channel)) {
        return RABBITDLP_VERDICT_ALLOW;
    }
    /* FltSendMessage(..., RABBITDLP_REPLY_TIMEOUT_MS). Timeout => ALLOW. */
    return RABBITDLP_VERDICT_ALLOW;
}

/*
 * PreCreate: se deja pasar la creación vacía. El contenido llega en WRITE.
 * Una apertura de solo lectura no se inspecciona.
 */
long RabbitDLPPreCreate(void *callback_data)
{
    (void)callback_data;
    return 0; /* FLT_PREOP_SUCCESS_NO_CALLBACK */
}

/*
 * PreWrite: único punto en el que este diseño puede negar bytes concretos
 * antes de que aterricen. No inspecciona IRP_PAGING_IO ni escrituras mapeadas
 * que el Memory Manager confirma más tarde.
 */
long RabbitDLPPreWrite(void *callback_data, unsigned long channel,
                       const unsigned char *write_buffer, unsigned long length)
{
    unsigned long verdict;
    unsigned long prefix_length;

    (void)callback_data;
    if (g_Mode == 0 || !RabbitDLPIsTargetChannel(channel)) {
        return 0;
    }
    prefix_length = length < RABBITDLP_MAX_PREFIX ? length : RABBITDLP_MAX_PREFIX;
    verdict = RabbitDLPAskUser(RABBITDLP_OP_WRITE, channel, write_buffer, prefix_length);
    if (verdict == RABBITDLP_VERDICT_DENY) {
        /* Completar el IRP: STATUS_ACCESS_DENIED, Information = 0. */
        return 1; /* FLT_PREOP_COMPLETE */
    }
    return 0;
}

long RabbitDLPPreSetInformation(void *callback_data, unsigned long channel)
{
    (void)callback_data;
    if (g_Mode == 2 && RabbitDLPIsTargetChannel(channel)) {
        /* Rename hacia USB/salida: el puente decide con el origen ya clasificado. */
        if (RabbitDLPAskUser(RABBITDLP_OP_SETINFO, channel, 0, 0) == RABBITDLP_VERDICT_DENY) {
            return 1;
        }
    }
    return 0;
}

/*
 * InstanceSetup: adjuntar volúmenes extraíbles y los volúmenes que hospedan
 * las raíces de salida configuradas. No se adjunta a todo el disco del sistema
 * salvo esas raíces.
 */
long RabbitDLPInstanceSetup(int removable, int hosts_egress_root)
{
    if (removable || hosts_egress_root) {
        return 0; /* STATUS_SUCCESS: adjuntar */
    }
    return 1; /* STATUS_FLT_DO_NOT_ATTACH */
}

long DriverEntry(void *driver_object, void *registry_path)
{
    (void)driver_object;
    (void)registry_path;
    g_Mode = 1; /* auditoría por defecto */
    g_PortConnected = 0;
    /* FltRegisterFilter + FltCreateCommunicationPort(RabbitDLPPort) + FltStartFiltering */
    return 0;
}
