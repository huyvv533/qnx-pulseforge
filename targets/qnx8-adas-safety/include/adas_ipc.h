#ifndef QNX8_ADAS_IPC_H
#define QNX8_ADAS_IPC_H

#include <stdint.h>
#include <sys/neutrino.h>
#include <sys/iomsg.h>

#define ADAS_LIDAR_DEV_PATH   "/dev/adas/lidar0"
#define ADAS_FUSION_ATTACH    "adas_fusion"
#define ADAS_BRAKE_ATTACH     "adas_brake"

#define PULSE_LIDAR_HAZARD        (_PULSE_CODE_MINAVAIL + 1)
#define PULSE_ACTUATOR_TELEMETRY  (_PULSE_CODE_MINAVAIL + 2)
#define PULSE_WATCHDOG_HEARTBEAT  (_PULSE_CODE_MINAVAIL + 3)

#define MSG_LIDAR_SCAN_FRAME      0x2101U
#define MSG_BRAKE_COMMAND         0x2102U

typedef struct {
    struct _pulse hdr;
    uint16_t      msg_type;
    uint16_t      reserved;
    uint32_t      sequence_id;
    uint32_t      obstacle_distance_mm;
    uint32_t      closing_speed_cms;
} adas_scan_msg_t;

typedef struct {
    uint32_t status_code;
    uint32_t applied_decel_mm_s2;
    uint64_t cycle_timestamp_ns;
} adas_reply_t;

#endif /* QNX8_ADAS_IPC_H */
