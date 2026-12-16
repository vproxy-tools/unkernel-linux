/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _ASM_WASM_TOPOLOGY_H
#define _ASM_WASM_TOPOLOGY_H

#if defined(CONFIG_SMP) && defined(CONFIG_KW_NATIVE)
#include <linux/cpumask.h>
#define topology_core_cpumask(cpu)		cpu_coregroup_mask(cpu)
#define topology_physical_package_id(cpu)	(0)
#define topology_core_id(cpu)			(cpu)
static inline const struct cpumask *cpu_coregroup_mask(int cpu)
{
	return cpu_online_mask;
}
#endif

#include <asm-generic/topology.h>

#endif /* _ASM_WASM_TOPOLOGY_H */
