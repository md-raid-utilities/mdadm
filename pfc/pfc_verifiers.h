// SPDX-License-Identifier: GPL-2.0-only
/*
 * VROC(TM) by Graid Technology Inc. Platform Firmware Compatibility checks.
 *
 * Provides functions and structures to verify compatibility of requested RAID layout by
 * VROC Graid RAID firmware.
 *
 * Copyright (C) 2026 Graid Technology Inc.
 *	Author: Blazej Kucman <blazej.kucman@graidtech.com>
 *	Co-Authored: Mateusz Kusiak <mateusz.kusiak@graidtech.com>
 */

#ifndef PFC_VROC_GRAID_H
#define PFC_VROC_GRAID_H

#include "../mdadm_status.h"

struct mddev_dev;
struct supertype;
struct shape;
struct pfc_raid_params;


/** VROC Graid Platform Firmware Compatibility Functions */

/**
 * pfc_vroc_graid_verify_featureset - Verify if the preppared RAID volume feature set in the final
 *				      stage of Create operation is supported by VROC Graid.
 *
 * @st: Pointer to the superblock structure.
 * @devlist: Pointer to the list of devices.
 *
 * Returns MDADM_STATUS_SUCCESS if the feature set is supported, MDADM_STATUS_ERROR otherwise.
 */
mdadm_status_t pfc_vroc_graid_verify_featureset(struct supertype *st, struct mddev_dev *devlist);

/**
 * pfc_vroc_graid_verify_raid_shape - Verify if the requested RAID shape is supported by VROC Graid.
 *
 * @params: Pointer to the RAID parameters structure.
 *
 * Returns MDADM_STATUS_SUCCESS if the RAID shape is supported, MDADM_STATUS_ERROR otherwise.
 */
mdadm_status_t pfc_vroc_graid_verify_raid_shape(const struct pfc_raid_params *params);

/**
 * pfc_vroc_graid_verify_md_device - Verify if the specified MD device is compatible with
 *				     VROC Graid firmware.
 *
 * @md_device: Name of the MD device.
 *
 * Returns MDADM_STATUS_SUCCESS if the MD device is compatible, MDADM_STATUS_ERROR otherwise.
 */
mdadm_status_t pfc_vroc_graid_verify_md_device(const char *md_device);

#endif /* PFC_VROC_GRAID_H */
