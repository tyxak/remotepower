# GPUs

**Hardware → GPUs** shows the GPUs in your fleet, NVIDIA and AMD. Each GPU is a card with its
utilisation, memory use, temperature, power draw and fan speed. The hottest GPUs come first,
then the busiest. A line above the cards gives the totals: GPUs and hosts, how many are NVIDIA
and AMD, the combined power draw, and how many are hot.

Each card also names its host, with **offline** after it when the host is down and **unmonitored**
when you do not monitor it. A temperature is green below the amber line, amber from the hot line
of the Thermal page and red from the GPU hot line (see Alerts). Use the box on the page to filter
by host or GPU name, and **Refresh** to reload.

## How hosts report

- The Linux agent reads NVIDIA cards with `nvidia-smi` and AMD cards with `rocm-smi`. If
  `rocm-smi` is missing it falls back to the kernel's `amdgpu` interface.
- The Windows agent reads NVIDIA cards with `nvidia-smi`.
- A host without these tools, or without a GPU, does not appear on the page. RemotePower keeps
  up to 16 GPUs per host.
- GPU data travels with the hardware report: the first check-in after the agent starts, then every
  fifth one, which is about every five minutes at the default one-minute poll interval. A freshly
  started agent reports within a minute.

## Trends

Each card draws two small charts, temperature and utilisation, for the last four hours or so.
The server keeps about 24 hours of samples per GPU. The host drawer lists the same GPUs under
**Audit → Health & hardware**.

## Alerts

GPU temperatures use the same alert as the other hardware sensors, so there is nothing extra to
set up:

- A GPU at or above the temperature threshold raises **High Temperature** (`temp_high`). It
  clears with `temp_normal` when the GPU cools down. The threshold is **Settings → Alert
  parameters → Hardware & power → Temperature (°C)**, 85 °C by default. It is one alert per host:
  it opens when the first sensor or GPU of the host crosses the line and closes when none is
  over it, so a second hot GPU on the same host raises nothing more, and the alert names the
  hottest one (as `GPU: <name>`).
- **Settings → Alert parameters → Thermal & GPU → GPU hot ≥ (°C)** (85 °C by default) only sets where the
  page marks a GPU as hot. It colours the temperature and feeds the "hot" count. It does not send
  an alert.
- There is no alert for sustained utilisation.

GPU temperatures also appear on the [Thermal](thermal.md) page, and GPU power draw counts
toward the total on the [Power](power.md) page when a host has no UPS reading.

Hosts you do not monitor are listed and flagged **unmonitored**, but they do not alert.

## Troubleshooting

| Problem | What to check |
| --- | --- |
| "No GPUs reported yet" | Run `nvidia-smi` or `rocm-smi` as the agent's user on the host. Wait up to five minutes for the next hardware report. |
| A card is missing | Only NVIDIA and AMD cards are read. Intel graphics and other vendors are not. Without `rocm-smi`, an AMD card needs the `amdgpu` driver. |
| Temperature shows as a dash | The tool did not return a value for that field. Some cards and virtual GPUs report no fan speed or power. |

## See also

[Thermal](thermal.md), [Power](power.md) and [Alert parameters](alert-parameters.md).
