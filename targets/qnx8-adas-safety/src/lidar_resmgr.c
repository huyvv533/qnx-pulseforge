/*
 * QNX OS 8.0 Resource Manager: LiDAR Front Obstacle Sensor (`/dev/adas/lidar0`)
 * Demonstrates:
 *   1. Priority-inheriting channel creation (NO _NTO_CHF_FIXED_PRIORITY)
 *   2. Least-privilege procmgr_ability() drop before servicing untrusted clients
 *   3. Acyclic synchronous MsgSend() forward to `adas_fusion` + non-blocking
 *      MsgSendPulse() feedback reception (`PULSE_ACTUATOR_TELEMETRY`) to prevent
 *      3-way Send-Blocked (`STATE_SEND` / `STATE_REPLY`) IPC deadlocks.
 */
#include <errno.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/dispatch.h>
#include <sys/iofunc.h>
#include <sys/neutrino.h>
#include <sys/procmgr.h>
#include "adas_ipc.h"

static resmgr_connect_funcs_t connect_funcs;
static resmgr_io_funcs_t      io_funcs;
static iofunc_attr_t          lidar_attr;

static int drop_lidar_privileges(void) {
    /* Retain only /dev/adas/lidar0 pathspace registration and 64-byte MMIO window */
    if (procmgr_ability(0,
            PROCMGR_ADN_NONROOT | PROCMGR_AOP_ALLOW | PROCMGR_AID_PATHSPACE,
            PROCMGR_ADN_NONROOT | PROCMGR_AOP_SUBRANGE | PROCMGR_AOP_ALLOW | PROCMGR_AID_MEM_PHYS,
            (uint64_t)0xFE204000ULL, (uint64_t)0xFE204FFFULL,
            PROCMGR_ADN_NONROOT | PROCMGR_AOP_DENY | PROCMGR_AOP_LOCK | PROCMGR_AID_EOL) != EOK) {
        return -1;
    }
    return setregid(101, 101) == 0 && setreuid(101, 101) == 0 ? 0 : -1;
}

int main(void) {
    struct sched_param sp = { .sched_priority = 55 };
    SchedSet(0, 0, SCHED_FIFO, &sp);

    /* Priority inheritance active by default when _NTO_CHF_FIXED_PRIORITY is omitted */
    int chid = ChannelCreate(_NTO_CHF_DISCONNECT | _NTO_CHF_UNBLOCK);
    if (chid == -1) {
        perror("ChannelCreate");
        return EXIT_FAILURE;
    }

    dispatch_t *dpp = dispatch_create_channel(chid, 0);
    resmgr_attr_t rattr;
    memset(&rattr, 0, sizeof(rattr));
    rattr.nparts_max = 1;
    rattr.msg_max_size = sizeof(adas_scan_msg_t);

    iofunc_func_init(_RESMGR_CONNECT_NFUNCS, &connect_funcs, _RESMGR_IO_NFUNCS, &io_funcs);
    iofunc_attr_init(&lidar_attr, S_IFNAM | 0660, NULL, NULL);

    if (resmgr_attach(dpp, &rattr, ADAS_LIDAR_DEV_PATH, _FTYPE_ANY, 0,
                      &connect_funcs, &io_funcs, &lidar_attr) == -1) {
        perror("resmgr_attach");
        return EXIT_FAILURE;
    }

    if (drop_lidar_privileges() != 0) {
        perror("drop_lidar_privileges");
        return EXIT_FAILURE;
    }

    int fusion_coid = name_open(ADAS_FUSION_ATTACH, 0);
    if (fusion_coid != -1) {
        adas_scan_msg_t scan = {
            .msg_type = MSG_LIDAR_SCAN_FRAME,
            .sequence_id = 1,
            .obstacle_distance_mm = 11800,
            .closing_speed_cms = 1450
        };
        adas_reply_t reply;
        /* Downstream acyclic synchronous send: lidar_resmgr (55) -> fusion_service (58) */
        MsgSend(fusion_coid, &scan, sizeof(scan), &reply, sizeof(reply));
    }

    adas_scan_msg_t rx;
    for (;;) {
        int rcvid = MsgReceive(chid, &rx, sizeof(rx), NULL);
        if (rcvid == 0) {
            /* Non-blocking telemetry pulse from brake_actuator — never blocks actuator! */
            if (rx.hdr.code == PULSE_ACTUATOR_TELEMETRY) {
                continue;
            }
        } else if (rcvid > 0) {
            adas_reply_t ok = { .status_code = 0, .applied_decel_mm_s2 = 0, .cycle_timestamp_ns = 0 };
            MsgReply(rcvid, EOK, &ok, sizeof(ok));
        }
    }
}
