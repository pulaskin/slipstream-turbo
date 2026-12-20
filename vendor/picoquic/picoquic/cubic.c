/*
* Author: Christian Huitema
* Copyright (c) 2019, Private Octopus, Inc.
* All rights reserved.
*
* Permission to use, copy, modify, and distribute this software for any
* purpose with or without fee is hereby granted, provided that the above
* copyright notice and this permission notice appear in all copies.
*
* THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
* ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
* WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
* DISCLAIMED. IN NO EVENT SHALL Private Octopus, Inc. BE LIABLE FOR ANY
* DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
* (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
* LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
* ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
* (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
* SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
*/

#include "picoquic_internal.h"
#include <stdlib.h>
#include <string.h>
#include "cc_common.h"

typedef enum {
    picoquic_cubic_alg_slow_start = 0,
    picoquic_cubic_alg_recovery,
    picoquic_cubic_alg_congestion_avoidance
} picoquic_cubic_alg_state_t;

typedef struct st_picoquic_cubic_state_t {
    picoquic_cubic_alg_state_t alg_state;
    uint64_t recovery_sequence;
    uint64_t start_of_epoch;
    uint64_t previous_start_of_epoch;
    double K;
    double W_max;
    double W_last_max;
    double C;
    double beta;
    double W_reno;
    uint64_t ssthresh;
    picoquic_min_max_rtt_t rtt_filter;
} picoquic_cubic_state_t;

static inline uint64_t picoquic_cubic_cwin_init(const picoquic_path_t* path_x)
{
    uint64_t base = 10 * (uint64_t)path_x->send_mtu;
    uint64_t floor_val;
    if (path_x->slipstream_gentle_cc == 1) {
        floor_val = 4096;
    } else if (path_x->slipstream_gentle_cc == 2) {
        floor_val = 20480;
    } else if (path_x->slipstream_gentle_cc == 3) {
        floor_val = 32768;
    } else if (path_x->slipstream_gentle_cc == 4) {
        floor_val = 49152;
    } else {
        floor_val = 28672;
    }
    return base > floor_val ? base : floor_val;
}

static inline uint64_t picoquic_cubic_cwin_min(const picoquic_path_t* path_x)
{
    uint64_t base = 2 * (uint64_t)path_x->send_mtu;
    uint64_t floor_val;
    if (path_x->slipstream_gentle_cc == 1) {
        floor_val = 1536;
    } else if (path_x->slipstream_gentle_cc == 2) {
        floor_val = 16384;
    } else if (path_x->slipstream_gentle_cc == 3) {
        floor_val = 20480;
    } else if (path_x->slipstream_gentle_cc == 4) {
        floor_val = 32768;
    } else {
        floor_val = 8192;
    }
    return base > floor_val ? base : floor_val;
}

static inline uint64_t picoquic_cubic_hystart_floor(const picoquic_path_t* path_x)
{
    if (path_x->slipstream_gentle_cc == 1) {
        return 6144;
    }
    if (path_x->slipstream_gentle_cc >= 2) {
        /* DoH (2), DoT (3), and plain TCP (4) run over reliable TCP; skip RTT-jitter HyStart slashing on LTE */
        return UINT64_MAX;
    }
    return 65536;
}

static inline double picoquic_cubic_eff_mtu(const picoquic_path_t* path_x)
{
    double floor_mtu;
    if (path_x->slipstream_gentle_cc == 1) {
        floor_mtu = 250.0;
    } else if (path_x->slipstream_gentle_cc == 2) {
        floor_mtu = 800.0;
    } else if (path_x->slipstream_gentle_cc == 3) {
        floor_mtu = 1000.0;
    } else if (path_x->slipstream_gentle_cc == 4) {
        floor_mtu = 1100.0;
    } else {
        floor_mtu = 600.0;
    }
    return ((double)path_x->send_mtu < floor_mtu) ? floor_mtu : (double)path_x->send_mtu;
}

/* Cap DoH/DoT/TCP upload CWND for 250-350ms mobile LTE BDP with COBS-255 (235B/pkt) & 6-IP x 2-slot pooling.
 * DoH (cc_profile=2): 48 KB; DoT (cc_profile=3): 44 KB (32 KB init / 20 KB min);
 * Plain TCP:1253/53 (cc_profile=4): 80 KB (48 KB init / 32 KB min). */
#define SLIPSTREAM_DOH_MAX_CWIN 49152
#define SLIPSTREAM_DOT_MAX_CWIN 45056
#define SLIPSTREAM_TCP_MAX_CWIN 81920

static inline void picoquic_cubic_clamp_doh_cwin(picoquic_path_t* path_x)
{
    if (path_x->slipstream_gentle_cc == 2 && path_x->cwin > SLIPSTREAM_DOH_MAX_CWIN) {
        path_x->cwin = SLIPSTREAM_DOH_MAX_CWIN;
    } else if (path_x->slipstream_gentle_cc == 3 && path_x->cwin > SLIPSTREAM_DOT_MAX_CWIN) {
        path_x->cwin = SLIPSTREAM_DOT_MAX_CWIN;
    } else if (path_x->slipstream_gentle_cc == 4 && path_x->cwin > SLIPSTREAM_TCP_MAX_CWIN) {
        path_x->cwin = SLIPSTREAM_TCP_MAX_CWIN;
    }
}

static void picoquic_cubic_reset(picoquic_cubic_state_t* cubic_state, picoquic_path_t* path_x, uint64_t current_time) {
    uint64_t cwin_init = picoquic_cubic_cwin_init(path_x);
    memset(&cubic_state->rtt_filter, 0, sizeof(picoquic_min_max_rtt_t));
    memset(cubic_state, 0, sizeof(picoquic_cubic_state_t));
    cubic_state->alg_state = picoquic_cubic_alg_slow_start;
    cubic_state->ssthresh = UINT64_MAX;
    cubic_state->W_last_max = (double)cubic_state->ssthresh / picoquic_cubic_eff_mtu(path_x);
    cubic_state->W_max = cubic_state->W_last_max;
    cubic_state->C = 0.6;
    cubic_state->beta = 19.0 / 20.0;
    cubic_state->start_of_epoch = current_time;
    cubic_state->previous_start_of_epoch = 0;
    cubic_state->W_reno = (double)cwin_init;
    cubic_state->recovery_sequence = 0;
    path_x->cwin = cwin_init;
}

static void picoquic_cubic_init(picoquic_cnx_t * cnx, picoquic_path_t* path_x, uint64_t current_time)
{
    /* Initialize the state of the congestion control algorithm */
    picoquic_cubic_state_t* cubic_state = (picoquic_cubic_state_t*)malloc(sizeof(picoquic_cubic_state_t));
    path_x->slipstream_gentle_cc = (cnx != NULL && cnx->quic != NULL) ? (uint8_t)cnx->quic->slipstream_gentle_cc : 0;
    path_x->congestion_alg_state = (void*)cubic_state;
    if (cubic_state != NULL) {
        picoquic_cubic_reset(cubic_state, path_x, current_time);
    }
}

static double picoquic_cubic_root(double x)
{
    /* First find an approximation */
    double v = 1;
    double y = 1.0;
    double y2;
    double y3;

    while (v > x * 8) {
        v /= 8;
        y /= 2;
    }

    while (v < x) {
        v *= 8;
        y *= 2;
    }

    for (int i = 0; i < 3; i++) {
        y2 = y * y;
        y3 = y2 * y;
        y += (x - y3) / (3.0*y2);
    }

    return y;
}

/* Compute W_cubic(t) = C * (t - K) ^ 3 + W_max */
static double picoquic_cubic_W_cubic(
    picoquic_cubic_state_t* cubic_state,
    uint64_t current_time)
{
    double delta_t_sec = ((double)(current_time - cubic_state->start_of_epoch) / 1000000.0) - cubic_state->K;
    double W_cubic = (cubic_state->C * (delta_t_sec * delta_t_sec * delta_t_sec)) + cubic_state->W_max;

    return W_cubic;
}

/* On entering congestion avoidance, need to compute the new coefficients
 * of the cubit curve */
static void picoquic_cubic_enter_avoidance(
    picoquic_cubic_state_t* cubic_state,
    uint64_t current_time)
{
    cubic_state->K = picoquic_cubic_root(cubic_state->W_max*(1.0 - cubic_state->beta) / cubic_state->C);
    cubic_state->alg_state = picoquic_cubic_alg_congestion_avoidance;
    cubic_state->start_of_epoch = current_time;
    cubic_state->previous_start_of_epoch = cubic_state->start_of_epoch;
}

/* The recovery state last 1 RTT, during which parameters will be frozen
 */
static void picoquic_cubic_enter_recovery(picoquic_cnx_t * cnx,
    picoquic_path_t* path_x,
    picoquic_congestion_notification_t notification,
    picoquic_cubic_state_t* cubic_state,
    uint64_t current_time)
{
    double eff_mtu = picoquic_cubic_eff_mtu(path_x);
    uint64_t cwin_min = picoquic_cubic_cwin_min(path_x);
    cubic_state->recovery_sequence = picoquic_cc_get_sequence_number(cnx, path_x);
    /* Update similar to new reno, but different beta */
    cubic_state->W_max = (double)path_x->cwin / eff_mtu;
    /* Apply fast convergence */
    if (cubic_state->W_max < cubic_state->W_last_max) {
        cubic_state->W_last_max = cubic_state->W_max;
        cubic_state->W_max = cubic_state->W_max *cubic_state->beta; 
    }
    else {
        cubic_state->W_last_max = cubic_state->W_max;
    }
    /* Compute the new ssthresh */
    cubic_state->ssthresh = (uint64_t)(cubic_state->W_max * cubic_state->beta * eff_mtu);
    if (cubic_state->ssthresh < cwin_min) {
        /* If things are that bad, fall back to slow start */

        cubic_state->alg_state = picoquic_cubic_alg_slow_start;
        cubic_state->ssthresh = UINT64_MAX;
        path_x->is_ssthresh_initialized = 0;
        cubic_state->previous_start_of_epoch = cubic_state->start_of_epoch;
        cubic_state->start_of_epoch = current_time;
        cubic_state->W_reno = (double)cwin_min;
        path_x->cwin = cwin_min;
    }
    else {
        if (notification == picoquic_congestion_notification_timeout) {
            path_x->cwin = cwin_min;
            cubic_state->previous_start_of_epoch = cubic_state->start_of_epoch;
            cubic_state->start_of_epoch = current_time;
            cubic_state->alg_state = picoquic_cubic_alg_slow_start;
        }
        else {
            /* Enter congestion avoidance immediately */
            picoquic_cubic_enter_avoidance(cubic_state, current_time);
            /* Compute the inital window for both Reno and Cubic */
            double W_cubic = picoquic_cubic_W_cubic(cubic_state, current_time);
            uint64_t win_cubic = (uint64_t)(W_cubic * eff_mtu);
            cubic_state->W_reno = ((double)path_x->cwin) / 2.0;

            /* Pick the largest */
            if (win_cubic > cubic_state->W_reno) {
                /* if cubic is larger than threshold, switch to cubic mode */
                path_x->cwin = win_cubic;
            }
            else {
                path_x->cwin = (uint64_t)cubic_state->W_reno;
            }
            if (path_x->cwin < cwin_min) {
                path_x->cwin = cwin_min;
            }
        }
    }
}

/* On spurious repeat notification, restore the previous congestion control.
 * Assume that K is still valid -- we only update it after exiting recovery.
 * Set cwin to the value of W_max before the recovery event
 * Set W_max to W_max_last, i.e. the value before the recovery event
 * Set the epoch back to where it was, by computing the inverse of the
 * W_cubic formula */
static void picoquic_cubic_correct_spurious(picoquic_path_t* path_x,
    picoquic_cubic_state_t* cubic_state,
    uint64_t current_time)
{
    if (cubic_state->ssthresh != UINT64_MAX) {
        double eff_mtu = picoquic_cubic_eff_mtu(path_x);
        cubic_state->W_max = cubic_state->W_last_max;
        picoquic_cubic_enter_avoidance(cubic_state, cubic_state->previous_start_of_epoch);
        double W_cubic = picoquic_cubic_W_cubic(cubic_state, current_time);
        cubic_state->W_reno = W_cubic * eff_mtu;
        cubic_state->ssthresh = (uint64_t)(cubic_state->W_max * cubic_state->beta * eff_mtu);
        path_x->cwin = (uint64_t)cubic_state->W_reno;
    }
}

static void cubic_update_bandwidth(picoquic_path_t* path_x)
{
    /* RTT measurements will happen after the bandwidth is estimated */
    uint64_t max_win = path_x->peak_bandwidth_estimate * path_x->smoothed_rtt / 1000000;
    uint64_t min_win = max_win /= 2;
    if (path_x->cwin < min_win) {
        path_x->cwin = min_win;
    }
}

/*
 * Properly implementing Cubic requires managing a number of
 * signals, such as packet losses or acknowledgements. We attempt
 * to condensate all that in a single API, which could be shared
 * by many different congestion control algorithms.
 */
static void picoquic_cubic_notify(
    picoquic_cnx_t* cnx, picoquic_path_t* path_x,
    picoquic_congestion_notification_t notification,
    picoquic_per_ack_state_t * ack_state,
    uint64_t current_time)
{
    picoquic_cubic_state_t* cubic_state = (picoquic_cubic_state_t*)path_x->congestion_alg_state;
    path_x->is_cc_data_updated = 1;

    if (cubic_state != NULL) {
        switch (cubic_state->alg_state) {
        case picoquic_cubic_alg_slow_start:
            switch (notification) {
            case picoquic_congestion_notification_acknowledgement:
                cubic_update_bandwidth(path_x);
                if (path_x->last_time_acked_data_frame_sent > path_x->last_sender_limited_time) {
                    picoquic_hystart_increase(path_x, &cubic_state->rtt_filter, ack_state->nb_bytes_acknowledged);
                    /* if cnx->cwin exceeds SSTHRESH, exit and go to CA */
                    if (path_x->cwin >= cubic_state->ssthresh) {
                        cubic_state->W_reno = ((double)path_x->cwin) / 2.0;
                        path_x->is_ssthresh_initialized = 1;
                        picoquic_cubic_enter_avoidance(cubic_state, current_time);
                    }
                }
                break;
            case picoquic_congestion_notification_repeat:
            case picoquic_congestion_notification_ecn_ec:
            case picoquic_congestion_notification_timeout:
                /* For compatibility with Linux-TCP deployments, we implement a filter so
                 * Cubic will only back off after repeated losses, not just after a single loss.
                 */
                if ((notification == picoquic_congestion_notification_ecn_ec ||
                    picoquic_hystart_loss_test(&cubic_state->rtt_filter, notification, ack_state->lost_packet_number, PICOQUIC_SMOOTHED_LOSS_THRESHOLD)) &&
                    (current_time - cubic_state->start_of_epoch > path_x->smoothed_rtt ||
                        cubic_state->recovery_sequence <= picoquic_cc_get_ack_number(cnx, path_x))) {
                    path_x->is_ssthresh_initialized = 1;
                    picoquic_cubic_enter_recovery(cnx, path_x, notification, cubic_state, current_time);
                }
                break;
            case picoquic_congestion_notification_spurious_repeat:
                /* Reset CWIN based on ssthresh, not based on current value. */
                picoquic_cubic_correct_spurious(path_x, cubic_state, current_time);
                break;
            case picoquic_congestion_notification_rtt_measurement:
                /* Using RTT increases as signal to get out of initial slow start */
                if (cubic_state->ssthresh == UINT64_MAX &&
                    path_x->cwin > picoquic_cubic_hystart_floor(path_x) &&
                    picoquic_hystart_test(&cubic_state->rtt_filter, (cnx->is_time_stamp_enabled) ? ack_state->one_way_delay : ack_state->rtt_measurement,
                        cnx->path[0]->pacing.packet_time_microsec, current_time, cnx->is_time_stamp_enabled)) {
                    /* RTT increased too much, get out of slow start! */
                    if (cubic_state->rtt_filter.rtt_filtered_min > PICOQUIC_TARGET_RENO_RTT){
                        double correction;
                        if (cubic_state->rtt_filter.rtt_filtered_min > PICOQUIC_TARGET_SATELLITE_RTT) {
                            correction = (double)PICOQUIC_TARGET_SATELLITE_RTT / (double)cubic_state->rtt_filter.rtt_filtered_min;
                        }
                        else {
                            correction = (double)PICOQUIC_TARGET_RENO_RTT / (double)cubic_state->rtt_filter.rtt_filtered_min;
                        }
                        uint64_t base_window = (uint64_t)(correction * (double)path_x->cwin);
                        uint64_t delta_window = path_x->cwin - base_window;
                        path_x->cwin -= (delta_window / 2);
                    }
                    cubic_state->ssthresh = path_x->cwin;
                    cubic_state->W_max = (double)path_x->cwin / picoquic_cubic_eff_mtu(path_x);
                    cubic_state->W_last_max = cubic_state->W_max;
                    cubic_state->W_reno = ((double)path_x->cwin);
                    path_x->is_ssthresh_initialized = 1;
                    picoquic_cubic_enter_avoidance(cubic_state, current_time);
                    /* apply a correction to enter the test phase immediately */
                    uint64_t K_micro = (uint64_t)(cubic_state->K * 1000000.0);
                    if (K_micro > current_time) {
                        cubic_state->K = ((double)current_time) / 1000000.0;
                        cubic_state->start_of_epoch = 0;
                    }
                    else {
                        cubic_state->start_of_epoch = current_time - K_micro;
                    }
                }

                break;
            case picoquic_congestion_notification_cwin_blocked:
                break;
            case picoquic_congestion_notification_reset:
                picoquic_cubic_reset(cubic_state, path_x, current_time);
                break;
            case picoquic_congestion_notification_seed_cwin:
                if (cubic_state->ssthresh == UINT64_MAX) {
                    if (path_x->cwin < ack_state->nb_bytes_acknowledged) {
                        path_x->cwin = ack_state->nb_bytes_acknowledged;
                    }
                    cubic_state->ssthresh = ack_state->nb_bytes_acknowledged;
                    cubic_state->W_max = (double)path_x->cwin / picoquic_cubic_eff_mtu(path_x);
                    cubic_state->W_last_max = cubic_state->W_max;
                    cubic_state->W_reno = ((double)path_x->cwin);
                    path_x->is_ssthresh_initialized = 1;
                    picoquic_cubic_enter_avoidance(cubic_state, current_time);
                }
                break;
            default:
                break;
            }
            break;
        case picoquic_cubic_alg_recovery:
            /* If the congestion notification is coming less than 1RTT after start,
			 * ignore it, unless it is a spurious retransmit detection */
            switch (notification) {
            case picoquic_congestion_notification_acknowledgement:
                /* exit recovery, move to CA or SS, depending on CWIN */
                cubic_state->alg_state = picoquic_cubic_alg_slow_start;
                path_x->cwin += ack_state->nb_bytes_acknowledged;
                /* if cnx->cwin exceeds SSTHRESH, exit and go to CA */
                if (path_x->cwin >= cubic_state->ssthresh) {
                    cubic_state->alg_state = picoquic_cubic_alg_congestion_avoidance;
                }
                break;
            case picoquic_congestion_notification_spurious_repeat:
                picoquic_cubic_correct_spurious(path_x, cubic_state, current_time);
                break;
            case picoquic_congestion_notification_repeat:
            case picoquic_congestion_notification_ecn_ec:
            case picoquic_congestion_notification_timeout:
                /* For compatibility with Linux-TCP deployments, we implement a filter so
                 * Cubic will only back off after repeated losses, not just after a single loss.
                 */
                if (ack_state->lost_packet_number >= cubic_state->recovery_sequence &&
                    (notification == picoquic_congestion_notification_ecn_ec ||
                        picoquic_hystart_loss_test(&cubic_state->rtt_filter, notification, ack_state->lost_packet_number, PICOQUIC_SMOOTHED_LOSS_THRESHOLD))) {
                    /* Re-enter recovery */
                    picoquic_cubic_enter_recovery(cnx, path_x, notification, cubic_state, current_time);
                }
                break;
            case picoquic_congestion_notification_rtt_measurement:
            case picoquic_congestion_notification_cwin_blocked:
                break;
            case picoquic_congestion_notification_reset:
                picoquic_cubic_reset(cubic_state, path_x, current_time);
                break;
            case picoquic_congestion_notification_seed_cwin:
            default:
                /* ignore */
                break;
            }
            break;
        case picoquic_cubic_alg_congestion_avoidance:
            switch (notification) {
            case picoquic_congestion_notification_acknowledgement: 
                if (path_x->last_time_acked_data_frame_sent > path_x->last_sender_limited_time) {
                    double W_cubic;
                    uint64_t win_cubic;
                    /* Protection against limited senders. */
                    if (cubic_state->start_of_epoch < path_x->last_sender_limited_time) {
                        cubic_state->start_of_epoch = path_x->last_sender_limited_time;
                    }
                    /* Compute the cubic formula */
                    double eff_mtu = picoquic_cubic_eff_mtu(path_x);
                    W_cubic = picoquic_cubic_W_cubic(cubic_state, current_time);
                    win_cubic = (uint64_t)(W_cubic * eff_mtu);
                    /* Also compute the Reno formula */
                    cubic_state->W_reno += ((double)ack_state->nb_bytes_acknowledged) * eff_mtu / cubic_state->W_reno;

                    /* Pick the largest */
                    if (win_cubic > cubic_state->W_reno) {
                        /* if cubic is larger than threshold, switch to cubic mode */
                        path_x->cwin = win_cubic;
                    }
                    else {
                        path_x->cwin = (uint64_t)cubic_state->W_reno;
                    }
                }
                break;
            case picoquic_congestion_notification_repeat:
            case picoquic_congestion_notification_ecn_ec:
            case picoquic_congestion_notification_timeout:
                /* For compatibility with Linux-TCP deployments, we implement a filter so
                 * Cubic will only back off after repeated losses, not just after a single loss.
                 */
                if (ack_state->lost_packet_number >= cubic_state->recovery_sequence &&
                    (notification == picoquic_congestion_notification_ecn_ec ||
                        picoquic_hystart_loss_test(&cubic_state->rtt_filter, notification, ack_state->lost_packet_number, PICOQUIC_SMOOTHED_LOSS_THRESHOLD))) {
                    /* Re-enter recovery */
                    picoquic_cubic_enter_recovery(cnx, path_x, notification, cubic_state, current_time);
                }
                break;
            case picoquic_congestion_notification_spurious_repeat:
                picoquic_cubic_correct_spurious(path_x, cubic_state, current_time);
                break;
            case picoquic_congestion_notification_cwin_blocked:
                break;
            case picoquic_congestion_notification_rtt_measurement:
                break;
            case picoquic_congestion_notification_reset:
                picoquic_cubic_reset(cubic_state, path_x, current_time);
                break;
            case picoquic_congestion_notification_seed_cwin:
            default:
                /* ignore */
                break;
            }
            break;
        default:
            break;
        }

        /* Compute pacing data */
        picoquic_cubic_clamp_doh_cwin(path_x);
        picoquic_update_pacing_data(cnx, path_x, cubic_state->alg_state == picoquic_cubic_alg_slow_start &&
            cubic_state->ssthresh == UINT64_MAX);
    }
}
/* Exit slow start on either long delay of high loss
 */
static void dcubic_exit_slow_start(
    picoquic_cnx_t* cnx, picoquic_path_t* path_x,
    picoquic_congestion_notification_t notification,
    picoquic_cubic_state_t* cubic_state,
    uint64_t current_time)
{
    if (cubic_state->ssthresh == UINT64_MAX) {
        path_x->is_ssthresh_initialized = 1;
        cubic_state->ssthresh = path_x->cwin;
        cubic_state->W_max = (double)path_x->cwin / picoquic_cubic_eff_mtu(path_x);
        cubic_state->W_last_max = cubic_state->W_max;
        cubic_state->W_reno = ((double)path_x->cwin);
        picoquic_cubic_enter_avoidance(cubic_state, current_time);
        /* apply a correction to enter the test phase immediately */
        uint64_t K_micro = (uint64_t)(cubic_state->K * 1000000.0);
        if (K_micro > current_time) {
            cubic_state->K = ((double)current_time) / 1000000.0;
            cubic_state->start_of_epoch = 0;
        }
        else {
            cubic_state->start_of_epoch = current_time - K_micro;
        }
    }
    else {
        if (current_time - cubic_state->start_of_epoch > path_x->smoothed_rtt ||
            cubic_state->recovery_sequence <= picoquic_cc_get_ack_number(cnx, path_x)) {
            /* re-enter recovery if this is a new event */
            picoquic_cubic_enter_recovery(cnx, path_x, notification, cubic_state, current_time);
        }
    }
}

/*
 * Define delay-based Cubic, dcubic, and alternative congestion control protocol similar to Cubic but 
 * using delay measurements instead of reacting to packet losses. This is a quic hack, intended for
 * trials of a lossy satellite networks.
 */
static void picoquic_dcubic_notify(
    picoquic_cnx_t* cnx, picoquic_path_t* path_x,
    picoquic_congestion_notification_t notification,
    picoquic_per_ack_state_t * ack_state,
    uint64_t current_time)
{
    picoquic_cubic_state_t* cubic_state = (picoquic_cubic_state_t*)path_x->congestion_alg_state;
    path_x->is_cc_data_updated = 1;
    if (cubic_state != NULL) {
        switch (cubic_state->alg_state) {
        case picoquic_cubic_alg_slow_start:
            switch (notification) {
            case picoquic_congestion_notification_acknowledgement:
                /* Same as Cubic */
                if (path_x->last_time_acked_data_frame_sent > path_x->last_sender_limited_time) {
                    picoquic_hystart_increase(path_x, &cubic_state->rtt_filter, ack_state->nb_bytes_acknowledged);
                    /* if cnx->cwin exceeds SSTHRESH, exit and go to CA */
                    if (path_x->cwin >= cubic_state->ssthresh) {
                        cubic_state->W_reno = ((double)path_x->cwin) / 2.0;
                        picoquic_cubic_enter_avoidance(cubic_state, current_time);
                    }
                }
                break;
            case picoquic_congestion_notification_ecn_ec:
                /* In contrast to Cubic, do nothing here */
                break;
            case picoquic_congestion_notification_repeat:
            case picoquic_congestion_notification_timeout:
                /* In contrast to Cubic, only exit on high losses */
                if (picoquic_hystart_loss_test(&cubic_state->rtt_filter, notification, ack_state->lost_packet_number, PICOQUIC_SMOOTHED_LOSS_THRESHOLD)) {
                    dcubic_exit_slow_start(cnx, path_x, notification, cubic_state, current_time);
                }
                break;
            case picoquic_congestion_notification_spurious_repeat:
                /* Unlike Cubic, losses have no effect so do nothing here */
                break;
            case picoquic_congestion_notification_rtt_measurement:
                /* if in slow start, increase the window for long delay RTT */
                if (path_x->rtt_min > PICOQUIC_TARGET_RENO_RTT && cubic_state->ssthresh == UINT64_MAX) {
                    uint64_t min_cwnd;

                    if (path_x->rtt_min > PICOQUIC_TARGET_SATELLITE_RTT) {
                        min_cwnd = (uint64_t)((double)picoquic_cubic_cwin_init(path_x) * (double)PICOQUIC_TARGET_SATELLITE_RTT / (double)PICOQUIC_TARGET_RENO_RTT);
                    }
                    else {
                        min_cwnd = (uint64_t)((double)picoquic_cubic_cwin_init(path_x) * (double)path_x->rtt_min / (double)PICOQUIC_TARGET_RENO_RTT);
                    }

                    if (min_cwnd > path_x->cwin) {
                        path_x->cwin = min_cwnd;
                    }
                }

                /* Using RTT increases as congestion signal. This is used
                 * for getting out of slow start, but also for ending a cycle
                 * during congestion avoidance */
                if (path_x->cwin > picoquic_cubic_hystart_floor(path_x) &&
                    picoquic_hystart_test(&cubic_state->rtt_filter, (cnx->is_time_stamp_enabled) ? ack_state->one_way_delay : ack_state->rtt_measurement,
                    cnx->path[0]->pacing.packet_time_microsec, current_time, cnx->is_time_stamp_enabled)) {
                    dcubic_exit_slow_start(cnx, path_x, notification, cubic_state, current_time);
                }
                break;
            case picoquic_congestion_notification_cwin_blocked:
                break;
            case picoquic_congestion_notification_reset:
                picoquic_cubic_reset(cubic_state, path_x, current_time);
                break;
            case picoquic_congestion_notification_seed_cwin:
                if (cubic_state->ssthresh == UINT64_MAX) {
                    if (path_x->cwin < ack_state->nb_bytes_acknowledged) {
                        path_x->cwin = ack_state->nb_bytes_acknowledged;
                    }
                }
                break;
            default:
                /* ignore */
                break;
            }
            break;
        case picoquic_cubic_alg_recovery:
            /* If the notification is coming less than 1RTT after start,
             * ignore it, unless it is a spurious retransmit detection */
            switch (notification) {
            case picoquic_congestion_notification_acknowledgement:
                /* exit recovery, move to CA or SS, depending on CWIN */
                cubic_state->alg_state = picoquic_cubic_alg_slow_start;
                path_x->cwin += ack_state->nb_bytes_acknowledged;
                /* if cnx->cwin exceeds SSTHRESH, exit and go to CA */
                if (path_x->cwin >= cubic_state->ssthresh) {
                    cubic_state->alg_state = picoquic_cubic_alg_congestion_avoidance;
                }
                break;
            case picoquic_congestion_notification_spurious_repeat:
                /* DO nothing */
                break;
            case picoquic_congestion_notification_ecn_ec:
            case picoquic_congestion_notification_repeat:
            case picoquic_congestion_notification_timeout:
                /* do nothing */
                break;
            case picoquic_congestion_notification_rtt_measurement:
                /* if in slow start, increase the window for long delay RTT */
                if (path_x->rtt_min > PICOQUIC_TARGET_RENO_RTT && cubic_state->ssthresh == UINT64_MAX) {
                    uint64_t min_cwnd;

                    if (path_x->rtt_min > PICOQUIC_TARGET_SATELLITE_RTT) {
                        min_cwnd = (uint64_t)((double)picoquic_cubic_cwin_init(path_x) * (double)PICOQUIC_TARGET_SATELLITE_RTT / (double)PICOQUIC_TARGET_RENO_RTT);
                    }
                    else {
                        min_cwnd = (uint64_t)((double)picoquic_cubic_cwin_init(path_x) * (double)path_x->rtt_min / (double)PICOQUIC_TARGET_RENO_RTT);
                    }

                    if (min_cwnd > path_x->cwin) {
                        path_x->cwin = min_cwnd;
                    }
                }

                if (path_x->cwin > picoquic_cubic_hystart_floor(path_x) &&
                    picoquic_hystart_test(&cubic_state->rtt_filter, (cnx->is_time_stamp_enabled) ? ack_state->one_way_delay : ack_state->rtt_measurement,
                    cnx->path[0]->pacing.packet_time_microsec, current_time, cnx->is_time_stamp_enabled)) {
                    if (current_time - cubic_state->start_of_epoch > path_x->smoothed_rtt ||
                        cubic_state->recovery_sequence <= picoquic_cc_get_ack_number(cnx, path_x)) {
                        /* re-enter recovery if this is a new event */
                        picoquic_cubic_enter_recovery(cnx, path_x, notification, cubic_state, current_time);
                    }
                }
                break;
            case picoquic_congestion_notification_cwin_blocked:
                break;
            case picoquic_congestion_notification_reset:
                picoquic_cubic_reset(cubic_state, path_x, current_time);
                break;
            case picoquic_congestion_notification_seed_cwin:
            default:
                /* ignore */
                break;
            }
            break;

        case picoquic_cubic_alg_congestion_avoidance:
            switch (notification) {
            case picoquic_congestion_notification_acknowledgement:
                if (path_x->last_time_acked_data_frame_sent > path_x->last_sender_limited_time) {
                    double W_cubic;
                    uint64_t win_cubic;
                    /* Protection against limited senders. */
                    if (cubic_state->start_of_epoch < path_x->last_sender_limited_time) {
                        cubic_state->start_of_epoch = path_x->last_sender_limited_time;
                    }
                    /* Compute the cubic formula */
                    double eff_mtu = picoquic_cubic_eff_mtu(path_x);
                    W_cubic = picoquic_cubic_W_cubic(cubic_state, current_time);
                    win_cubic = (uint64_t)(W_cubic * eff_mtu);
                    /* Also compute the Reno formula */
                    cubic_state->W_reno += ((double)ack_state->nb_bytes_acknowledged) * eff_mtu / cubic_state->W_reno;

                    /* Pick the largest */
                    if (win_cubic > cubic_state->W_reno) {
                        /* if cubic is larger than threshold, switch to cubic mode */
                        path_x->cwin = win_cubic;
                    }
                    else {
                        path_x->cwin = (uint64_t)cubic_state->W_reno;
                    }
                }
                break;
            case picoquic_congestion_notification_ecn_ec:
                /* Do nothing */
                break;
            case picoquic_congestion_notification_repeat:
            case picoquic_congestion_notification_timeout:
                /* In contrast to Cubic, only exit on high losses */
                if (picoquic_hystart_loss_test(&cubic_state->rtt_filter, notification, ack_state->lost_packet_number, PICOQUIC_SMOOTHED_LOSS_THRESHOLD) &&
                    ack_state->lost_packet_number > cubic_state->recovery_sequence) {
                    /* re-enter recovery */
                    picoquic_cubic_enter_recovery(cnx, path_x, notification, cubic_state, current_time);
                }
                break;
            case picoquic_congestion_notification_spurious_repeat:
                /* Do nothing */
                break;
            case picoquic_congestion_notification_cwin_blocked:
                break;
            case picoquic_congestion_notification_rtt_measurement:
                if (path_x->cwin > picoquic_cubic_hystart_floor(path_x) &&
                    picoquic_hystart_test(&cubic_state->rtt_filter, (cnx->is_time_stamp_enabled) ? ack_state->one_way_delay : ack_state->rtt_measurement,
                    cnx->path[0]->pacing.packet_time_microsec, current_time, cnx->is_time_stamp_enabled)) {
                    if (current_time - cubic_state->start_of_epoch > path_x->smoothed_rtt ||
                        cubic_state->recovery_sequence <= picoquic_cc_get_ack_number(cnx, path_x)) {
                        /* re-enter recovery */
                        picoquic_cubic_enter_recovery(cnx, path_x, notification, cubic_state, current_time);
                    }
                }
                break;
            case picoquic_congestion_notification_reset:
                picoquic_cubic_reset(cubic_state, path_x, current_time);
                break;
            case picoquic_congestion_notification_seed_cwin:
            default:
                /* ignore */
                break;
            }
            break;
        default:
            break;
        }

        /* Compute pacing data */
        picoquic_cubic_clamp_doh_cwin(path_x);
        picoquic_update_pacing_data(cnx, path_x, 
            cubic_state->alg_state == picoquic_cubic_alg_slow_start && cubic_state->ssthresh == UINT64_MAX);
    }
}


/* Release the state of the congestion control algorithm */
static void picoquic_cubic_delete(picoquic_path_t* path_x)
{
    if (path_x->congestion_alg_state != NULL) {
        free(path_x->congestion_alg_state);
        path_x->congestion_alg_state = NULL;
    }
}

/* Observe the state of congestion control */

void picoquic_cubic_observe(picoquic_path_t* path_x, uint64_t* cc_state, uint64_t* cc_param)
{
    picoquic_cubic_state_t* cubic_state = (picoquic_cubic_state_t*)path_x->congestion_alg_state;
    *cc_state = (uint64_t)cubic_state->alg_state;
    *cc_param = (uint64_t)cubic_state->W_max;
}


/* Definition record for the Cubic algorithm */

#define picoquic_cubic_ID "cubic" /* CBIC */
#define picoquic_dcubic_ID "dcubic" /* DBIC */

picoquic_congestion_algorithm_t picoquic_cubic_algorithm_struct = {
    picoquic_cubic_ID, PICOQUIC_CC_ALGO_NUMBER_CUBIC,
    picoquic_cubic_init,
    picoquic_cubic_notify,
    picoquic_cubic_delete,
    picoquic_cubic_observe
};

picoquic_congestion_algorithm_t picoquic_dcubic_algorithm_struct = {
    picoquic_dcubic_ID, PICOQUIC_CC_ALGO_NUMBER_DCUBIC,
    picoquic_cubic_init,
    picoquic_dcubic_notify,
    picoquic_cubic_delete,
    picoquic_cubic_observe
};

picoquic_congestion_algorithm_t* picoquic_cubic_algorithm = &picoquic_cubic_algorithm_struct;
picoquic_congestion_algorithm_t* picoquic_dcubic_algorithm = &picoquic_dcubic_algorithm_struct;
