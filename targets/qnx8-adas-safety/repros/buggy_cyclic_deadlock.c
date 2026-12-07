/*
 * Counterexample Reproducer (`repros/buggy_cyclic_deadlock.c`)
 * Intentionally exhibits 3 real-world QNX 8.0 hazards caught by `pulseforge audit`:
 *   1. QNX-IPC-001 (CRITICAL): 3-node synchronous MsgSend cycle
 *      lidar_resmgr -> fusion_service -> brake_actuator -> lidar_resmgr
 *   2. QNX-IPC-002 (HIGH): ChannelCreate(_NTO_CHF_FIXED_PRIORITY) disables QNX
 *      priority inheritance on a SCHED_FIFO priority-63 safety path
 *   3. QNX-SECPOL-001 (CRITICAL): Unbounded PROCMGR_AID_MEM_PHYS without
 *      PROCMGR_AOP_SUBRANGE grants arbitrary physical RAM access to non-root process
 */
#include <sys/neutrino.h>
#include <sys/procmgr.h>
#include <sys/dispatch.h>

void lidar_resmgr_buggy(void) {
    int chid = ChannelCreate(_NTO_CHF_FIXED_PRIORITY);
    resmgr_attach(NULL, NULL, "/dev/adas/lidar0", 0, 0, NULL, NULL, NULL);
    procmgr_ability(0, PROCMGR_ADN_NONROOT | PROCMGR_AOP_ALLOW | PROCMGR_AID_MEM_PHYS, PROCMGR_AID_EOL);
    int fusion_coid = name_open("adas_fusion", 0);
    MsgSend(fusion_coid, "scan", 4, NULL, 0);
    (void)chid;
}

void fusion_service_buggy(void) {
    name_attach(NULL, "adas_fusion", 0);
    int brake_coid = name_open("adas_brake", 0);
    MsgSend(brake_coid, "cmd", 3, NULL, 0);
}

void brake_actuator_buggy(void) {
    name_attach(NULL, "adas_brake", 0);
    int lidar_coid = open("/dev/adas/lidar0", 0);
    /* BUG: Synchronous MsgSend back to upstream sender closes a 3-way Send-Blocked cycle! */
    MsgSend(lidar_coid, "ack", 3, NULL, 0);
}
