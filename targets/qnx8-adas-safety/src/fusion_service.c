/*
 * QNX OS 8.0 Sensor Fusion Service (`adas_fusion`) + Emergency Brake Actuator (`adas_brake`)
 * Acyclic Send Hierarchy: lidar_resmgr -> fusion_service -> brake_actuator
 * Reverse telemetry uses non-blocking MsgSendPulse() to guarantee freedom from Send-Wait cycles.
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
    struct sched_param sp = { .sched_priority = 58 };
    SchedSet(0, 0, SCHED_FIFO, &sp);

    name_attach_t *attach = name_attach(NULL, ADAS_FUSION_ATTACH, 0);
    if (attach == NULL) {
        perror("name_attach");
        return EXIT_FAILURE;
    }

    procmgr_ability(0,
        PROCMGR_ADN_NONROOT | PROCMGR_AOP_ALLOW | PROCMGR_AID_PATHSPACE,
        PROCMGR_ADN_NONROOT | PROCMGR_AOP_DENY | PROCMGR_AOP_LOCK | PROCMGR_AID_EOL);
    setregid(102, 102);
    setreuid(102, 102);

    int brake_coid = name_open(ADAS_BRAKE_ATTACH, 0);
    adas_scan_msg_t msg;

    for (;;) {
        int rcvid = MsgReceive(attach->chid, &msg, sizeof(msg), NULL);
        if (rcvid > 0) {
            adas_reply_t brake_rep = { 0 };
            if (brake_coid != -1 && msg.obstacle_distance_mm < 15000U) {
                msg.msg_type = MSG_BRAKE_COMMAND;
                MsgSend(brake_coid, &msg, sizeof(msg), &brake_rep, sizeof(brake_rep));
            }
            MsgReply(rcvid, EOK, &brake_rep, sizeof(brake_rep));
        }
    }
}
