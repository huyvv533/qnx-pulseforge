/*
 * QNX OS 8.0 Real-Time Emergency Brake Actuator (`adas_brake`)
 * Runs at SCHED_FIFO priority 63 (highest safety-critical tier) and emits
 * non-blocking MsgSendPulse(..., SIGEV_PULSE_PRIO_INHERIT, ...) back to
 * `/dev/adas/lidar0` so reverse notifications never block the brake loop.
 */
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/dispatch.h>
#include <sys/neutrino.h>
#include <sys/procmgr.h>
#include "adas_ipc.h"

int main(void) {
    struct sched_param sp = { .sched_priority = 63 };
    SchedSet(0, 0, SCHED_FIFO, &sp);

    name_attach_t *attach = name_attach(NULL, ADAS_BRAKE_ATTACH, 0);
    if (attach == NULL) {
        perror("name_attach");
        return EXIT_FAILURE;
    }

    procmgr_ability(0,
        PROCMGR_ADN_NONROOT | PROCMGR_AOP_ALLOW | PROCMGR_AID_PATHSPACE,
        PROCMGR_ADN_NONROOT | PROCMGR_AOP_ALLOW | PROCMGR_AID_IO,
        PROCMGR_ADN_NONROOT | PROCMGR_AOP_DENY | PROCMGR_AOP_LOCK | PROCMGR_AID_EOL);
    setregid(103, 103);
    setreuid(103, 103);

    int lidar_fd = open(ADAS_LIDAR_DEV_PATH, O_RDONLY);
    adas_scan_msg_t cmd;

    for (;;) {
        int rcvid = MsgReceive(attach->chid, &cmd, sizeof(cmd), NULL);
        if (rcvid > 0) {
            adas_reply_t rep = {
                .status_code = 0,
                .applied_decel_mm_s2 = 7800U,
                .cycle_timestamp_ns = 100000ULL
            };
            MsgReply(rcvid, EOK, &rep, sizeof(rep));

            if (lidar_fd != -1) {
                /* Asynchronous pulse avoids brake_actuator -> lidar_resmgr Send-Wait cycle */
                MsgSendPulse(lidar_fd, SIGEV_PULSE_PRIO_INHERIT,
                             PULSE_ACTUATOR_TELEMETRY, (int)rep.applied_decel_mm_s2);
            }
        }
    }
}
