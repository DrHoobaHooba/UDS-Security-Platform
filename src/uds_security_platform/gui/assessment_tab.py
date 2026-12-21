"""Desktop view for the shared bounded read-only assessment runtime."""

from __future__ import annotations

import json
import queue
import tkinter as tk
from copy import deepcopy
from threading import Thread
from tkinter import BooleanVar, StringVar, Text, ttk

from uds_security_platform.config.models import AppConfig
from uds_security_platform.core.exceptions import ConfigurationError, PlatformError
from uds_security_platform.integration.assessment import AssessmentRunner


def _config_for_run(
    config: AppConfig,
    *,
    read_dtc_information: bool,
    read_scaling_data_by_identifier: bool,
    read_memory_by_address: bool | None = None,
) -> AppConfig:
    allowed = config.access_profile.allowed_service_ids
    if read_dtc_information and 0x19 not in allowed:
        raise ConfigurationError("access profile does not allow service 0x19")
    if read_scaling_data_by_identifier and 0x24 not in allowed:
        raise ConfigurationError("access profile does not allow service 0x24")
    if read_memory_by_address and 0x23 not in allowed:
        raise ConfigurationError("access profile does not allow service 0x23")
    run_config = deepcopy(config)
    run_config.assessment.read_dtc_information = read_dtc_information
    run_config.assessment.read_scaling_data_by_identifier = (
        read_scaling_data_by_identifier
    )
    if read_memory_by_address is not None:
        run_config.assessment.read_memory_by_address = read_memory_by_address
    return run_config


class AssessmentTab(ttk.Frame):
    """Run the same explicit-mode assessment used by the CLI without blocking Tk."""

    def __init__(self, parent: tk.Misc, config: AppConfig) -> None:
        super().__init__(parent)
        self._config = config
        self._runner: AssessmentRunner | None = None
        self._worker: Thread | None = None
        self._completed: queue.SimpleQueue[tuple[dict[str, object] | None, str | None]] = (
            queue.SimpleQueue()
        )
        self._mode = StringVar(value="simulation")
        self._transport = StringVar(value="can")
        self._authorize = BooleanVar(value=False)
        self._read_dtc = BooleanVar(value=config.assessment.read_dtc_information)
        self._read_scaling = BooleanVar(
            value=config.assessment.read_scaling_data_by_identifier
        )
        self._read_memory = BooleanVar(value=config.assessment.read_memory_by_address)

        ttk.Label(self, text="Read-only UDS assessment", style="App.Heading.TLabel").pack(
            anchor="w", padx=16, pady=(16, 8)
        )
        ttk.Label(
            self,
            text=(
                "Uses the configured DID allowlist and assessment limits. Hardware mode "
                "requires the explicit authorization checkbox and configured target."
            ),
            wraplength=900,
            justify="left",
            style="App.Body.TLabel",
        ).pack(anchor="w", padx=16, pady=(0, 12))

        controls = ttk.Frame(self)
        controls.pack(fill="x", padx=16, pady=4)
        ttk.Label(controls, text="Mode").pack(side="left")
        self._mode_select = ttk.Combobox(
            controls, textvariable=self._mode, values=("simulation", "hardware"),
            state="readonly", width=14,
        )
        self._mode_select.pack(side="left", padx=(8, 16))
        ttk.Checkbutton(
            controls,
            text="I authorize bounded read-only active testing on an isolated bench",
            variable=self._authorize,
        ).pack(side="left")
        self._run_button = ttk.Button(
            controls, text="Run assessment", command=self._start,
        )
        self._run_button.pack(side="right", padx=(8, 0))
        self._cancel_button = ttk.Button(
            controls, text="Cancel", command=self.cancel, state="disabled",
        )
        self._cancel_button.pack(side="right")
        self._preview_button = ttk.Button(
            controls, text="Preview plan", command=self._preview,
        )
        self._preview_button.pack(side="right", padx=(8, 0))

        transport_controls = ttk.Frame(self)
        transport_controls.pack(fill="x", padx=16, pady=4)
        ttk.Label(transport_controls, text="Transport").pack(side="left")
        ttk.Combobox(
            transport_controls, textvariable=self._transport, values=("can", "doip"),
            state="readonly", width=8,
        ).pack(side="left", padx=8)
        tester = (
            f"0x{config.doip.tester_address:04X}"
            if config.doip.tester_address is not None else "unset"
        )
        target = (
            f"0x{config.doip.target_address:04X}"
            if config.doip.target_address is not None else "unset"
        )
        ttk.Label(
            transport_controls,
            text=(
                f"DoIP YAML target: host={config.doip.host or 'unset'}, "
                f"tester={tester}, ECU={target}"
            ),
        ).pack(side="left", padx=8)

        options = ttk.LabelFrame(self, text="Optional read-only services")
        options.pack(fill="x", padx=16, pady=(4, 8))
        allowed_services = set(config.access_profile.allowed_service_ids)
        self._read_dtc_check = ttk.Checkbutton(
            options,
            text=(
                "Read DTC information (0x19)"
                + ("" if 0x19 in allowed_services else " - not permitted by access profile")
            ),
            variable=self._read_dtc,
        )
        self._read_dtc_check.pack(anchor="w", padx=8, pady=2)
        self._read_scaling_check = ttk.Checkbutton(
            options,
            text=(
                "Read scaling data for configured DIDs (0x24)"
                + ("" if 0x24 in allowed_services else " - not permitted by access profile")
            ),
            variable=self._read_scaling,
        )
        self._read_scaling_check.pack(anchor="w", padx=8, pady=2)
        self._read_memory_check = ttk.Checkbutton(
            options,
            text=(
                "Read configured memory ranges (0x23; may expose sensitive data)"
                + ("" if 0x23 in allowed_services else " - not permitted by access profile")
            ),
            variable=self._read_memory,
        )
        self._read_memory_check.pack(anchor="w", padx=8, pady=2)

        self._status = ttk.Label(self, text="Ready", style="App.Body.TLabel")
        self._status.pack(anchor="w", padx=16, pady=8)
        self._output = Text(self, height=20, wrap="word", state="disabled")
        self._output.pack(fill="both", expand=True, padx=16, pady=(0, 16))
        self.after(100, self._poll)

    def _preview(self) -> None:
        if self.is_running():
            return
        try:
            config = _config_for_run(
                self._config,
                read_dtc_information=self._read_dtc.get(),
                read_scaling_data_by_identifier=self._read_scaling.get(),
                read_memory_by_address=self._read_memory.get(),
            )
            preview = AssessmentRunner(config).preview(
                self._mode.get(), active_authorized=self._authorize.get(),
                transport=self._transport.get(),
            )
        except (PlatformError, OSError, ValueError, RuntimeError) as exc:
            self._status.configure(text=f"Preview failed: {exc}")
            self._replace_output(f"{type(exc).__name__}: {exc}")
            return
        self._status.configure(text="Preview only - no transport was opened.")
        self._replace_output(json.dumps(preview, indent=2))

    def _start(self) -> None:
        if self.is_running():
            return
        mode = self._mode.get()
        authorized = self._authorize.get()
        if mode == "hardware" and not authorized:
            self._status.configure(
                text="Hardware mode requires explicit isolated-bench authorization."
            )
            return
        try:
            run_config = _config_for_run(
                self._config,
                read_dtc_information=self._read_dtc.get(),
                read_scaling_data_by_identifier=self._read_scaling.get(),
                read_memory_by_address=self._read_memory.get(),
            )
            runner = AssessmentRunner(run_config)
        except (PlatformError, OSError, ValueError, RuntimeError) as exc:
            self._status.configure(text=f"Assessment configuration failed: {exc}")
            self._replace_output(f"{type(exc).__name__}: {exc}")
            return
        self._runner = runner
        self._run_button.configure(state="disabled")
        self._cancel_button.configure(state="normal")
        self._status.configure(text=f"Running {mode} assessment...")
        self._worker = Thread(
            target=self._execute, args=(runner, mode, authorized, self._transport.get()),
            name="uds-gui-assessment", daemon=False,
        )
        self._worker.start()

    def _execute(
        self, runner: AssessmentRunner, mode: str, authorized: bool, transport: str,
    ) -> None:
        try:
            result = runner.run(mode, active_authorized=authorized, transport=transport)
            self._completed.put((result, None))
        except (PlatformError, OSError, ValueError, RuntimeError) as exc:
            self._completed.put((None, f"{type(exc).__name__}: {exc}"))

    def _poll(self) -> None:
        if not self.winfo_exists():
            return
        try:
            while True:
                result, error = self._completed.get_nowait()
                self._worker = None
                self._runner = None
                self._run_button.configure(state="normal")
                self._cancel_button.configure(state="disabled")
                if error is not None:
                    self._status.configure(text=f"Assessment failed: {error}")
                    self._replace_output(error)
                elif result is not None:
                    artifacts = result.get("artifacts")
                    report_path = (
                        artifacts.get("json", "no report path")
                        if isinstance(artifacts, dict)
                        else "no report path"
                    )
                    self._status.configure(
                        text=f"Assessment {result.get('status')}: "
                        f"{report_path}"
                    )
                    self._replace_output(json.dumps(result, indent=2))
        except queue.Empty:
            pass
        self.after(100, self._poll)

    def _replace_output(self, value: str) -> None:
        self._output.configure(state="normal")
        self._output.delete("1.0", "end")
        self._output.insert("1.0", value)
        self._output.configure(state="disabled")

    def cancel(self) -> None:
        if self._runner is not None:
            self._runner.cancel()
            self._status.configure(text="Cancellation requested; draining active I/O...")

    def is_running(self) -> bool:
        return self._worker is not None and self._worker.is_alive()
