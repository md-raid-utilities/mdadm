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

#include "pfc.h"
#include "pfc_verifiers.h"
#include "../mdadm.h"

#define PFC_VROC_GRAID_OPT_STR "vroc_graid"

mapping_t pfc_options[] = {
	{ PFC_VROC_GRAID_OPT_STR,    PFC_VROC_GRAID },
	{ NULL,                      PFC_UNKNOWN },
};

char *get_boot_option_str(enum pfc_option_e pfc_option)
{
	return map_num(pfc_options, pfc_option);
}

enum pfc_option_e pfc_get_option_from_str(const char *pfc_option_str)
{
	if (!pfc_option_str)
		return PFC_UNKNOWN;

	return map_name(pfc_options, (char *)pfc_option_str);
}

mdadm_status_t pfc_is_option_known(const char *pfc_option_str)
{
	if (!pfc_option_str)
		return MDADM_STATUS_ERROR;
	if (map_name(pfc_options, (char *)pfc_option_str) == PFC_UNKNOWN)
		return MDADM_STATUS_ERROR;
	return MDADM_STATUS_SUCCESS;
}

mdadm_status_t pfc_create_mode_verifier(struct pfc_raid_params *pfc_rp)
{
	if (!pfc_rp || !pfc_rp->shape)
		return MDADM_STATUS_ERROR;

	switch (pfc_rp->pfc_option) {
	case PFC_VROC_GRAID:
		return pfc_vroc_graid_verify_raid_shape(pfc_rp);
	default:
		pr_err_pfc("Create: unsupported option: %d\n", pfc_rp->pfc_option);
		return MDADM_STATUS_ERROR;
	}
}

mdadm_status_t
pfc_verify_featureset(struct supertype *st, struct mddev_dev *devlist, enum pfc_option_e pfc_option)
{
	if (!devlist || !st)
		return MDADM_STATUS_ERROR;

	switch (pfc_option) {
	case PFC_VROC_GRAID:
		return pfc_vroc_graid_verify_featureset(st, devlist);
	default:
		pr_err_pfc("Featureset verifier: unsupported option: %d\n", pfc_option);
		return MDADM_STATUS_ERROR;
	}
}

mdadm_status_t pfc_md_verify(const char *volume_name, const char *pfc_option_str)
{
	enum pfc_option_e pfc_option = pfc_get_option_from_str(pfc_option_str);
	mdadm_status_t status = MDADM_STATUS_SUCCESS;

	switch (pfc_option) {
	case PFC_VROC_GRAID:
		status = pfc_vroc_graid_verify_md_device(volume_name);
		break;
	default:
		pr_err_pfc("MD device verifier: unsupported option: %d\n", pfc_option);
		return MDADM_STATUS_ERROR;
	}

	if (status != MDADM_STATUS_SUCCESS)
		pr_err_pfc("MD device verification failed: %s\n", volume_name);
	return status;
}
