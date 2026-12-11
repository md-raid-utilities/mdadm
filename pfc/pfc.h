// SPDX-License-Identifier: GPL-2.0-only
/*
 * Platform Firmware Compatibility checks.
 *
 * Verify if request RAID is compatible with requested platform firmware.
 *
 * Copyright (C) 2026 Graid Technology Inc.
 *      Author: Blazej Kucman <blazej.kucman@graidtech.com>
 *      Author: Mateusz Kusiak <mateusz.kusiak@graidtech.com>
 */

#ifndef PFC_H
#define PFC_H

#include <linux/types.h>

#include "../mdadm_status.h"

struct mddev_dev;
struct shape;
struct supertype;

#define pr_err_pfc(fmt, args...) \
	fprintf(stderr, "%s: [PFC_VERIFIER]: " fmt, Name, ##args)

/**
 * enum pfc_option_e - PFC option types.
 */
enum pfc_option_e {
	PFC_VROC_GRAID = 0,
	PFC_UNKNOWN = -1,
};

/**
 * struct pfc_raid_params - Parameters for PFC RAID verification.
 *
 * This structure contains all necessary information to verify if the requested
 * RAID shape is compatible with the platform firmware.
 */
struct pfc_raid_params {
	enum pfc_option_e pfc_option;
	struct mddev_dev *devlist;
	int metadata_version;
	struct shape *shape;
	char *metadata_str;
	__u32 feature_map;
	char *homehost;
};

/**
 * pfc_create_mode_verifier - Check whether the initial RAID layout meets the firmware requirements.
 *
 * @pfc_rp: Pointer to pfc_raid_params structure, containing boot option, RAID shape,
 *	    and native metadata information.
 *
 * Return: mdadm_status_t indicating success or error.
 */
mdadm_status_t pfc_create_mode_verifier(struct pfc_raid_params *pfc_rp);

/**
 * pfc_verify_featureset - Verify if the prepared shape of the RAID array is compatible with
 *                         the platform firmware.
 *
 * @st: Pointer to the supertype structure representing the RAID array.
 * @devlist: List of devices in the RAID array.
 * @pfc_option: PFC option to verify against.
 *
 * Return: mdadm_status_t indicating success or error
 */
mdadm_status_t
pfc_verify_featureset(struct supertype *st, struct mddev_dev *devlist,
		      enum pfc_option_e pfc_option);

/**
 * pfc_is_option_known - Check if the given PFC option is recognized
 *
 * @pfc_option_str: PFC option string to verify.
 *
 * Return: mdadm_status_t indicating if PFC option is known.
 */
mdadm_status_t pfc_is_option_known(const char *pfc_option_str);

/**
 * pfc_get_option_from_str - Parse PFC option string to enum value
 *
 * @pfc_option_str: PFC option string to parse.
 *
 * Return: pfc_option_e enum value corresponding to the string.
 */
enum pfc_option_e pfc_get_option_from_str(const char *pfc_option_str);

/**
 * pfc_md_verify - Verify if MD device is compatible with firmware driver.
 *
 * @volume_name: Name of the MD device.
 * @pfc_option_str: PFC option string.
 *
 * Return: mdadm_status_t indicating success or error.
 */
mdadm_status_t pfc_md_verify(const char *volume_name, const char *pfc_option_str);

#endif /* PFC_H */
