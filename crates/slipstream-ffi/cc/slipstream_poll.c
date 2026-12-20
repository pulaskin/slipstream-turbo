#include "picoquic_internal.h"

void slipstream_request_poll(picoquic_cnx_t *cnx) {
    if (cnx == NULL) {
        return;
    }
    cnx->is_poll_requested = 1;
}

void slipstream_clear_poll(picoquic_cnx_t *cnx) {
    if (cnx == NULL) {
        return;
    }
    cnx->is_poll_requested = 0;
}

int slipstream_is_flow_blocked(picoquic_cnx_t *cnx) {
    if (cnx == NULL) {
        return 0;
    }
    return (cnx->flow_blocked || cnx->stream_blocked) ? 1 : 0;
}

int slipstream_has_ready_stream(picoquic_cnx_t *cnx) {
    if (cnx == NULL) {
        return 0;
    }
    return picoquic_find_ready_stream(cnx) != NULL ? 1 : 0;
}

int slipstream_has_bulk_data(picoquic_cnx_t *cnx) {
    if (cnx == NULL) {
        return 0;
    }
    if (picoquic_find_ready_stream(cnx) != NULL) {
        return 1;
    }
    if (picoquic_first_data_repeat_packet(cnx) != NULL) {
        return 1;
    }
    return 0;
}

void slipstream_mark_ack_needed(picoquic_cnx_t *cnx, uint64_t current_time) {
    if (cnx == NULL || cnx->cnx_state != picoquic_state_ready) {
        return;
    }
    if (cnx->nb_paths <= 0 || cnx->path[0] == NULL) {
        return;
    }
    picoquic_set_ack_needed(cnx, current_time, picoquic_packet_context_application, cnx->path[0], 1);
}

void slipstream_disable_ack_delay(picoquic_cnx_t *cnx) {
    if (cnx == NULL) {
        return;
    }
    cnx->no_ack_delay = 1;
}

void slipstream_set_tcp_batch_mode(picoquic_cnx_t *cnx, int enabled) {
    if (cnx == NULL) {
        return;
    }
    cnx->slipstream_tcp_batch_mode = enabled ? 1 : 0;
    cnx->is_preemptive_repeat_enabled = enabled ? 0 : 1;
}

uint64_t slipstream_cnx_data_received(picoquic_cnx_t *cnx) {
    if (cnx == NULL) {
        return 0;
    }
    return cnx->data_received;
}

int slipstream_find_path_id_by_addr(picoquic_cnx_t *cnx, const struct sockaddr* addr_peer) {
    if (cnx == NULL || addr_peer == NULL || addr_peer->sa_family == 0) {
        return -1;
    }

    for (int path_id = 0; path_id < cnx->nb_paths; path_id++) {
        picoquic_path_t* path_x = cnx->path[path_id];
        if (path_x == NULL) {
            continue;
        }
        if (path_x->path_is_demoted || path_x->path_abandon_received || path_x->path_abandon_sent) {
            continue;
        }
        if (picoquic_compare_addr((struct sockaddr*) &path_x->peer_addr, addr_peer) != 0) {
            continue;
        }
        return path_id;
    }

    return -1;
}

int slipstream_get_path_id_from_unique(picoquic_cnx_t *cnx, uint64_t unique_path_id) {
    if (cnx == NULL) {
        return -1;
    }
    int path_id = picoquic_get_path_id_from_unique(cnx, unique_path_id);
    if (path_id < 0 || path_id >= cnx->nb_paths) {
        return -1;
    }
    picoquic_path_t* path_x = cnx->path[path_id];
    if (path_x == NULL) {
        return -1;
    }
    if (path_x->path_is_demoted || path_x->path_abandon_received || path_x->path_abandon_sent) {
        return -1;
    }
    return path_id;
}

uint64_t slipstream_get_max_streams_bidir_remote(picoquic_cnx_t *cnx) {
    if (cnx == NULL || cnx->remote_parameters_received == 0) {
        return 0;
    }
    /* STREAM_RANK_FROM_ID is 1-based and returns stream count, not a zero-based index. */
    return STREAM_RANK_FROM_ID(cnx->max_stream_id_bidir_remote);
}

uint64_t slipstream_stream_send_backlog(picoquic_cnx_t *cnx, uint64_t stream_id) {
    if (cnx == NULL) {
        return 0;
    }
    picoquic_stream_head_t *stream = picoquic_find_stream(cnx, stream_id);
    if (stream == NULL) {
        return 0;
    }
    uint64_t total = 0;
    for (picoquic_stream_queue_node_t *node = stream->send_queue; node != NULL; node = node->next_stream_data) {
        if (node->length > node->offset) {
            total += (uint64_t)(node->length - node->offset);
        }
    }
    return total;
}

uint64_t slipstream_cnx_send_backlog(picoquic_cnx_t *cnx) {
    if (cnx == NULL) {
        return 0;
    }
    uint64_t total = 0;
    for (picoquic_stream_head_t *stream = cnx->first_output_stream; stream != NULL; stream = stream->next_output_stream) {
        for (picoquic_stream_queue_node_t *node = stream->send_queue; node != NULL; node = node->next_stream_data) {
            if (node->length > node->offset) {
                total += (uint64_t)(node->length - node->offset);
            }
        }
    }
    return total;
}

void slipstream_set_gentle_cc(picoquic_quic_t *quic, int gentle) {
    if (quic == NULL) {
        return;
    }
    quic->slipstream_gentle_cc = (uint8_t)((gentle <= 0) ? 0 : (gentle >= 4 ? 4 : gentle));
}
