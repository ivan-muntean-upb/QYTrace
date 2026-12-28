"""nmap adapter — service and version detection on already-discovered ports.

Meant to follow a port scanner (naabu / rustscan): it consumes the ``host:port``
targets the port stage passes downstream and runs ``nmap -sV`` against exactly
those ports, so the pipeline learns *what* is listening, not just that a port is
open. nmap is a ``source: local`` tool — installed by the user (apt/brew/winget),
not downloaded by the framework.

nmap has no JSONL mode, so the adapter is ``buffered``: it asks nmap for XML on
stdout (``-oX -``) and parses the whole document once in :meth:`parse_output`.
"""

from __future__ import annotations

from xml.etree.ElementTree import Element, ParseError

from defusedxml.common import DefusedXmlException
from defusedxml.ElementTree import fromstring

from qytrace.logging import get_logger
from qytrace.pipeline.schemas import NmapResult
from qytrace.plugin import BaseTool, ToolContext, ToolPlugin, ToolRecord
from qytrace.tools.targets import hostname_of

LOG = get_logger("tools.nmap")


class NmapTool(BaseTool):
    # One invocation per discovered host:port (via the engine's fan-out), each
    # producing one small XML document parsed at once.
    per_target = True
    buffered = True

    target_prompt = "Target host[:port], IP or URL"

    @staticmethod
    def _split(target: str) -> tuple[str, str | None]:
        """``example.com:22`` -> ``("example.com", "22")``; a bare host/URL -> ``(host, None)``.

        Only a trailing ``:<digits>`` on an otherwise scheme-less target is read
        as the port — after the brackets for an IPv6 address (``[::1]:22``); a URL
        keeps its own port via :func:`hostname_of`.
        """
        if target.startswith("["):
            address, _, port = target[1:].partition("]")
            return address, port[1:] if port.startswith(":") and port[1:].isdigit() else None
        if "://" not in target and target.count(":") == 1:
            host, _, port = target.partition(":")
            if port.isdigit():
                return hostname_of(host), port
        parsed = hostname_of(target)
        # hostname_of drops a URL's port; recover it so -sV targets that port.
        if "://" in target:
            tail = target.split("://", 1)[1]
            hostport = tail.split("/", 1)[0]
            if hostport.startswith("["):
                return NmapTool._split(hostport)
            if hostport.count(":") == 1 and hostport.rsplit(":", 1)[1].isdigit():
                return parsed, hostport.rsplit(":", 1)[1]
        return parsed, None

    def build_cmd(self, ctx: ToolContext) -> list[str]:
        target = ctx.target or ""
        host, port = self._split(target)
        cmd = [str(self.binary), "-sV", "-Pn"]
        if ":" in host:  # an IPv6 address: without -6 nmap scans nothing and still exits 0
            cmd.append("-6")
        if port is not None:
            cmd += ["-p", port]
        cmd += [host, "-oX", "-", *self.static_flags()]
        return cmd

    def parse_output(self, text: str) -> list[ToolRecord]:
        """Parse an nmap ``-oX`` document into one record per open port with a service."""
        text = text.strip()
        if not text:
            return []
        try:
            # defusedxml: nmap's service/version fields echo target-controlled
            # banners, so block XXE / entity-expansion while allowing the DOCTYPE.
            root = fromstring(text)
        except (ParseError, DefusedXmlException) as exc:
            LOG.warning("nmap: its report cannot be read, so the result is empty: %s", exc)
            return []
        if root.find("host") is None:  # an unknown name, say: nmap still exits 0
            LOG.warning("nmap: no host was scanned")
        # Asked about one port, which a scanner has just found open: silence would hide
        # that nmap could not reach it. A whole-host scan lists other ports in passing.
        scan = root.find("scaninfo")
        one_port = scan is not None and scan.get("numservices") == "1"
        records: list[ToolRecord] = []
        index = 0
        for host_el in root.findall("host"):
            host = self._host_name(host_el)
            address_el = host_el.find("address")
            address = address_el.get("addr", "") if address_el is not None else ""
            for port_el in host_el.findall("./ports/port"):
                service_el = port_el.find("service")
                state_el = port_el.find("state")
                # nmap names a closed port's service too, from its table of port numbers.
                closed = state_el is not None and not state_el.get("state", "").startswith("open")
                portid = port_el.get("portid", "")
                if closed and one_port and state_el is not None:
                    LOG.warning(
                        "nmap: no service for port %s of %s, nmap sees it as %s (%s)",
                        portid, host, state_el.get("state"), state_el.get("reason", "no reason given"),
                    )
                if service_el is None or closed:
                    continue
                service = service_el.get("name", "")
                product = service_el.get("product", "")
                version = service_el.get("version", "")
                extrainfo = service_el.get("extrainfo", "")
                detail = " ".join(
                    part for part in (service, product, version, f"({extrainfo})" if extrainfo else "") if part
                )
                index += 1
                records.append(
                    NmapResult(
                        tool=self.name,
                        line_number=index,
                        host=host,
                        port=int(portid) if portid.isdigit() else 0,
                        service=service,
                        product=product,
                        version=version,
                        protocol=port_el.get("protocol", "tcp"),
                        ip=address,
                        extrainfo=extrainfo,
                        ostype=service_el.get("ostype", ""),
                        tunnel=service_el.get("tunnel", ""),
                        cpe=[cpe.text for cpe in service_el.findall("cpe") if cpe.text],
                        service_detail=detail,
                        target=f"[{host}]:{portid}" if ":" in host else f"{host}:{portid}",
                        kind="service",
                    )
                )
        return records

    @staticmethod
    def _host_name(host_el: Element) -> str:
        """The scanned host: the hostname nmap was given, else its address.

        A ``PTR`` name is what reverse DNS says about the address. For a scanned
        IP it would list a second host, one nobody asked to scan."""
        for hostname in host_el.findall("./hostnames/hostname"):
            if hostname.get("name") and hostname.get("type") != "PTR":
                return hostname.get("name", "")
        address = host_el.find("address")
        return address.get("addr", "") if address is not None else ""


PLUGIN = ToolPlugin(contract=1, adapter=NmapTool, record=NmapResult)
