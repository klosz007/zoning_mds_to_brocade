#!/usr/bin/env python3
"""
Cisco MDS NX-OS to Brocade SAN Switch Zoning Conversion Script

Reads Cisco MDS running configuration from a file, extracts zoning information,
and converts it to Brocade FOS commands.

Author: Network Automation Script
Version: 1.0
"""

import argparse
import sys
import re
from dataclasses import dataclass, field
from typing import Dict, List, Set, Optional, Tuple
from datetime import datetime
from enum import Enum
from collections import OrderedDict


class MemberType(Enum):
    """Enumeration of zone member types"""
    PWWN = "pwwn"
    DEVICE_ALIAS = "device-alias"
    FCALIAS = "fcalias"
    FCID = "fcid"
    DOMAIN_PORT = "domain-port"
    SYMBOLIC_NODENAME = "symbolic-nodename"
    FWWN = "fwwn"
    INTERFACE = "interface"


@dataclass
class ZoneMember:
    """Represents a zone or alias member"""
    member_type: MemberType
    value: str
    
    def __hash__(self):
        return hash((self.member_type, self.value))
    
    def __eq__(self, other):
        if isinstance(other, ZoneMember):
            return self.member_type == other.member_type and self.value == other.value
        return False


@dataclass
class DeviceAlias:
    """Represents a device alias"""
    name: str
    pwwn: str


@dataclass
class FcAlias:
    """Represents an FC alias"""
    name: str
    vsan: int
    members: List[ZoneMember] = field(default_factory=list)


@dataclass
class Zone:
    """Represents a zone"""
    name: str
    vsan: int
    members: List[ZoneMember] = field(default_factory=list)


@dataclass
class ZoneSet:
    """Represents a zoneset"""
    name: str
    vsan: int
    members: List[str] = field(default_factory=list)  # Zone names
    is_active: bool = False


@dataclass
class VSANZoningConfig:
    """Represents complete zoning configuration for a VSAN"""
    vsan: int
    device_aliases: Dict[str, DeviceAlias] = field(default_factory=dict)
    fc_aliases: Dict[str, FcAlias] = field(default_factory=dict)
    zones: Dict[str, Zone] = field(default_factory=dict)
    zonesets: Dict[str, ZoneSet] = field(default_factory=dict)
    active_zoneset: Optional[str] = None
    default_zone: str = "deny"


class CiscoMDSParser:
    """Parser for Cisco MDS NX-OS configuration"""
    
    # WWPN pattern (various formats)
    WWPN_PATTERN = re.compile(
        r'([0-9a-fA-F]{2}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}:'
        r'[0-9a-fA-F]{2}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2})'
    )
    
    def __init__(self, config_text: str, verbose: bool = False):
        """
        Initialize parser with configuration text
        
        Args:
            config_text: Full running configuration text
            verbose: Enable verbose output
        """
        self.config_text = config_text
        self.config_lines = config_text.split('\n')
        self.verbose = verbose
        
        # Global device aliases (not VSAN specific)
        self.device_aliases: Dict[str, DeviceAlias] = {}
        
        # VSAN-specific zoning configurations
        self.vsan_configs: Dict[int, VSANZoningConfig] = {}
        
    def log(self, message: str):
        """Print verbose log message"""
        if self.verbose:
            print(f"[DEBUG] {message}")
    
    def normalize_wwpn(self, wwpn: str) -> str:
        """
        Normalize WWPN to standard format (xx:xx:xx:xx:xx:xx:xx:xx)
        
        Args:
            wwpn: WWPN in various formats
            
        Returns:
            Normalized WWPN string
        """
        # Remove any non-hex characters except colons
        clean = re.sub(r'[^0-9a-fA-F:]', '', wwpn)
        
        # If no colons, add them
        if ':' not in clean and len(clean) == 16:
            clean = ':'.join([clean[i:i+2] for i in range(0, 16, 2)])
        
        return clean.lower()
    
    def get_or_create_vsan_config(self, vsan: int) -> VSANZoningConfig:
        """Get or create VSAN configuration"""
        if vsan not in self.vsan_configs:
            self.vsan_configs[vsan] = VSANZoningConfig(vsan=vsan)
            # Copy device aliases to VSAN config
            self.vsan_configs[vsan].device_aliases = self.device_aliases.copy()
        return self.vsan_configs[vsan]
    
    def parse_device_aliases(self):
        """Parse device-alias database section"""
        self.log("Parsing device aliases...")
        
        in_device_alias_db = False
        
        for line in self.config_lines:
            stripped = line.strip()
            
            # Start of device-alias database
            if stripped == 'device-alias database':
                in_device_alias_db = True
                continue
            
            # End of device-alias database
            if in_device_alias_db and stripped and not stripped.startswith('device-alias'):
                if not line.startswith(' ') and not line.startswith('\t'):
                    in_device_alias_db = False
                    continue
            
            # Parse device-alias entry
            if in_device_alias_db:
                match = re.match(
                    r'\s*device-alias\s+name\s+(\S+)\s+pwwn\s+(\S+)',
                    line,
                    re.IGNORECASE
                )
                if match:
                    name = match.group(1)
                    pwwn = self.normalize_wwpn(match.group(2))
                    self.device_aliases[name] = DeviceAlias(name=name, pwwn=pwwn)
                    self.log(f"  Found device-alias: {name} -> {pwwn}")
        
        self.log(f"  Total device aliases: {len(self.device_aliases)}")
    
    def parse_fc_aliases(self):
        """Parse fcalias definitions"""
        self.log("Parsing FC aliases...")
        
        current_alias: Optional[FcAlias] = None
        
        for line in self.config_lines:
            stripped = line.strip()
            
            # Start of fcalias definition
            match = re.match(r'fcalias\s+name\s+(\S+)\s+vsan\s+(\d+)', stripped, re.IGNORECASE)
            if match:
                name = match.group(1)
                vsan = int(match.group(2))
                current_alias = FcAlias(name=name, vsan=vsan)
                
                vsan_config = self.get_or_create_vsan_config(vsan)
                vsan_config.fc_aliases[name] = current_alias
                self.log(f"  Found fcalias: {name} (VSAN {vsan})")
                continue
            
            # Parse fcalias members
            if current_alias and (line.startswith(' ') or line.startswith('\t')):
                member = self.parse_member(stripped)
                if member:
                    current_alias.members.append(member)
                    self.log(f"    Member: {member.member_type.value} {member.value}")
            elif current_alias and stripped and not line.startswith(' '):
                current_alias = None
    
    def parse_zones(self):
        """Parse zone definitions"""
        self.log("Parsing zones...")
        
        current_zone: Optional[Zone] = None
        
        for line in self.config_lines:
            stripped = line.strip()
            
            # Start of zone definition (but not zoneset)
            match = re.match(r'^zone\s+name\s+(\S+)\s+vsan\s+(\d+)', stripped, re.IGNORECASE)
            if match:
                name = match.group(1)
                vsan = int(match.group(2))
                current_zone = Zone(name=name, vsan=vsan)
                
                vsan_config = self.get_or_create_vsan_config(vsan)
                vsan_config.zones[name] = current_zone
                self.log(f"  Found zone: {name} (VSAN {vsan})")
                continue
            
            # Parse zone members
            if current_zone and (line.startswith(' ') or line.startswith('\t')):
                member = self.parse_member(stripped)
                if member:
                    current_zone.members.append(member)
                    self.log(f"    Member: {member.member_type.value} {member.value}")
            elif current_zone and stripped and not line.startswith(' '):
                # Check if this is a new zone definition
                if not re.match(r'^zone\s+name', stripped, re.IGNORECASE):
                    current_zone = None
    
    def parse_zonesets(self):
        """Parse zoneset definitions"""
        self.log("Parsing zonesets...")
        
        current_zoneset: Optional[ZoneSet] = None
        
        for line in self.config_lines:
            stripped = line.strip()
            
            # Start of zoneset definition
            match = re.match(r'^zoneset\s+name\s+(\S+)\s+vsan\s+(\d+)', stripped, re.IGNORECASE)
            if match:
                name = match.group(1)
                vsan = int(match.group(2))
                current_zoneset = ZoneSet(name=name, vsan=vsan)
                
                vsan_config = self.get_or_create_vsan_config(vsan)
                vsan_config.zonesets[name] = current_zoneset
                self.log(f"  Found zoneset: {name} (VSAN {vsan})")
                continue
            
            # Parse zoneset members (zone names)
            if current_zoneset and (line.startswith(' ') or line.startswith('\t')):
                member_match = re.match(r'member\s+(\S+)', stripped, re.IGNORECASE)
                if member_match:
                    zone_name = member_match.group(1)
                    current_zoneset.members.append(zone_name)
                    self.log(f"    Zone member: {zone_name}")
            elif current_zoneset and stripped and not line.startswith(' '):
                if not re.match(r'^zoneset\s+name', stripped, re.IGNORECASE):
                    current_zoneset = None
    
    def parse_active_zonesets(self):
        """Parse active zoneset information"""
        self.log("Parsing active zonesets...")
        
        for line in self.config_lines:
            stripped = line.strip()
            
            # Match zoneset activate command
            match = re.match(
                r'zoneset\s+activate\s+name\s+(\S+)\s+vsan\s+(\d+)',
                stripped,
                re.IGNORECASE
            )
            if match:
                name = match.group(1)
                vsan = int(match.group(2))
                
                vsan_config = self.get_or_create_vsan_config(vsan)
                vsan_config.active_zoneset = name
                
                if name in vsan_config.zonesets:
                    vsan_config.zonesets[name].is_active = True
                
                self.log(f"  Active zoneset for VSAN {vsan}: {name}")
    
    def parse_default_zone(self):
        """Parse default zone policy"""
        self.log("Parsing default zone policy...")
        
        for line in self.config_lines:
            stripped = line.strip()
            
            match = re.match(
                r'zone\s+default-zone\s+permit\s+vsan\s+(\d+)',
                stripped,
                re.IGNORECASE
            )
            if match:
                vsan = int(match.group(1))
                vsan_config = self.get_or_create_vsan_config(vsan)
                vsan_config.default_zone = "permit"
                self.log(f"  VSAN {vsan}: default-zone permit")
    
    def parse_member(self, line: str) -> Optional[ZoneMember]:
        """
        Parse a member line and return ZoneMember object
        
        Args:
            line: Member line text
            
        Returns:
            ZoneMember object or None if not a valid member
        """
        # PWWN member
        match = re.match(r'member\s+pwwn\s+(\S+)', line, re.IGNORECASE)
        if match:
            pwwn = self.normalize_wwpn(match.group(1))
            return ZoneMember(MemberType.PWWN, pwwn)
        
        # Device-alias member
        match = re.match(r'member\s+device-alias\s+(\S+)', line, re.IGNORECASE)
        if match:
            return ZoneMember(MemberType.DEVICE_ALIAS, match.group(1))
        
        # FC alias member
        match = re.match(r'member\s+fcalias\s+(\S+)', line, re.IGNORECASE)
        if match:
            return ZoneMember(MemberType.FCALIAS, match.group(1))
        
        # FC ID member
        match = re.match(r'member\s+fcid\s+(\S+)', line, re.IGNORECASE)
        if match:
            return ZoneMember(MemberType.FCID, match.group(1))
        
        # Domain/Port member
        match = re.match(r'member\s+domain-id\s+(\d+)\s+port-number\s+(\S+)', line, re.IGNORECASE)
        if match:
            value = f"d,{match.group(1)};p,{match.group(2)}"
            return ZoneMember(MemberType.DOMAIN_PORT, value)
        
        # FWWN member
        match = re.match(r'member\s+fwwn\s+(\S+)', line, re.IGNORECASE)
        if match:
            return ZoneMember(MemberType.FWWN, self.normalize_wwpn(match.group(1)))
        
        # Interface member
        match = re.match(r'member\s+interface\s+(\S+)', line, re.IGNORECASE)
        if match:
            return ZoneMember(MemberType.INTERFACE, match.group(1))
        
        # Symbolic nodename member
        match = re.match(r'member\s+symbolic-nodename\s+(\S+)', line, re.IGNORECASE)
        if match:
            return ZoneMember(MemberType.SYMBOLIC_NODENAME, match.group(1))
        
        return None
    
    def parse(self) -> Dict[int, VSANZoningConfig]:
        """
        Parse entire configuration and return zoning configurations by VSAN
        
        Returns:
            Dictionary mapping VSAN ID to VSANZoningConfig
        """
        self.parse_device_aliases()
        self.parse_fc_aliases()
        self.parse_zones()
        self.parse_zonesets()
        self.parse_active_zonesets()
        self.parse_default_zone()
        
        # Add device aliases to all VSAN configs
        for vsan_config in self.vsan_configs.values():
            vsan_config.device_aliases = self.device_aliases.copy()
        
        return self.vsan_configs


class BrocadeCommandGenerator:
    """Generator for Brocade FOS zoning commands"""
    
    def __init__(self, vsan_config: VSANZoningConfig, 
                 resolve_aliases: bool = True,
                 verbose: bool = False):
        """
        Initialize generator with VSAN zoning configuration
        
        Args:
            vsan_config: VSAN zoning configuration
            resolve_aliases: Resolve device-aliases to WWPNs
            verbose: Enable verbose output
        """
        self.vsan_config = vsan_config
        self.resolve_aliases = resolve_aliases
        self.verbose = verbose
        self.commands: List[str] = []
        self.warnings: List[str] = []
        
    def log(self, message: str):
        """Print verbose log message"""
        if self.verbose:
            print(f"[DEBUG] {message}")
    
    def add_warning(self, warning: str):
        """Add a warning message"""
        self.warnings.append(warning)
        self.log(f"WARNING: {warning}")
    
    def normalize_name(self, name: str) -> str:
        """
        Normalize name for Brocade compatibility
        
        Brocade naming rules:
        - Max 64 characters
        - Alphanumeric, underscore, hyphen, dollar sign
        - Must start with letter
        
        Args:
            name: Original name
            
        Returns:
            Normalized name
        """
        # Replace invalid characters with underscore
        normalized = re.sub(r'[^a-zA-Z0-9_\-$]', '_', name)
        
        # Ensure starts with letter
        if normalized and not normalized[0].isalpha():
            normalized = 'A_' + normalized
        
        # Truncate to 64 characters
        if len(normalized) > 64:
            normalized = normalized[:64]
            self.add_warning(f"Name truncated: {name} -> {normalized}")
        
        return normalized
    
    def format_wwpn_brocade(self, wwpn: str) -> str:
        """
        Format WWPN for Brocade (xx:xx:xx:xx:xx:xx:xx:xx)
        
        Args:
            wwpn: WWPN string
            
        Returns:
            Brocade-formatted WWPN
        """
        # Ensure lowercase and proper format
        clean = wwpn.lower().replace('.', ':')
        
        # If no colons, add them
        if ':' not in clean and len(clean) >= 16:
            clean = ':'.join([clean[i:i+2] for i in range(0, 16, 2)])
        
        return clean
    
    def resolve_member_to_wwpns(self, member: ZoneMember) -> List[str]:
        """
        Resolve a zone member to list of WWPNs
        
        Args:
            member: Zone member
            
        Returns:
            List of WWPN strings
        """
        if member.member_type == MemberType.PWWN:
            return [self.format_wwpn_brocade(member.value)]
        
        elif member.member_type == MemberType.DEVICE_ALIAS:
            if member.value in self.vsan_config.device_aliases:
                da = self.vsan_config.device_aliases[member.value]
                return [self.format_wwpn_brocade(da.pwwn)]
            else:
                self.add_warning(f"Device-alias not found: {member.value}")
                return []
        
        elif member.member_type == MemberType.FCID:
            # FCID format for Brocade (if supported)
            # Some Brocade switches support D,ID format
            self.add_warning(f"FCID member may need manual conversion: {member.value}")
            return [member.value]
        
        elif member.member_type == MemberType.FWWN:
            return [self.format_wwpn_brocade(member.value)]
        
        elif member.member_type == MemberType.DOMAIN_PORT:
            # Domain/port members - Brocade uses different format
            self.add_warning(f"Domain/port member needs manual conversion: {member.value}")
            return [member.value]
        
        else:
            self.add_warning(f"Unsupported member type: {member.member_type.value} = {member.value}")
            return []
    
    def get_alias_members(self, alias_name: str) -> List[str]:
        """
        Get all WWPN members from an fc_alias, resolving device-aliases
        
        Args:
            alias_name: FC alias name
            
        Returns:
            List of WWPNs
        """
        wwpns = []
        
        if alias_name in self.vsan_config.fc_aliases:
            fc_alias = self.vsan_config.fc_aliases[alias_name]
            for member in fc_alias.members:
                wwpns.extend(self.resolve_member_to_wwpns(member))
        else:
            self.add_warning(f"FC alias not found: {alias_name}")
        
        return wwpns
    
    def generate_alias_commands(self) -> List[str]:
        """
        Generate Brocade alias commands from device-aliases and fc-aliases
        
        Returns:
            List of Brocade alias commands
        """
        commands = []
        commands.append("")
        commands.append("# ============================================")
        commands.append(f"# Alias Definitions (VSAN {self.vsan_config.vsan})")
        commands.append("# ============================================")
        
        # Track created aliases to avoid duplicates
        created_aliases: Set[str] = set()
        
        # Create aliases from device-aliases (simple WWPN aliases)
        if self.vsan_config.device_aliases:
            commands.append("")
            commands.append("# Device Aliases (converted to Brocade aliases)")
            
            for name, da in sorted(self.vsan_config.device_aliases.items()):
                brocade_name = self.normalize_name(name)
                wwpn = self.format_wwpn_brocade(da.pwwn)
                
                if brocade_name not in created_aliases:
                    commands.append(f'alicreate "{brocade_name}", "{wwpn}"')
                    created_aliases.add(brocade_name)
        
        # Create aliases from fc-aliases
        if self.vsan_config.fc_aliases:
            commands.append("")
            commands.append("# FC Aliases (converted to Brocade aliases)")
            
            for name, fc_alias in sorted(self.vsan_config.fc_aliases.items()):
                brocade_name = self.normalize_name(name)
                
                # Skip if already created as device-alias
                if brocade_name in created_aliases:
                    commands.append(f"# Skipping {brocade_name} - already created")
                    continue
                
                # Collect all WWPNs for this alias
                wwpns = []
                for member in fc_alias.members:
                    resolved = self.resolve_member_to_wwpns(member)
                    wwpns.extend(resolved)
                
                if wwpns:
                    # First WWPN creates the alias
                    commands.append(f'alicreate "{brocade_name}", "{wwpns[0]}"')
                    created_aliases.add(brocade_name)
                    
                    # Additional WWPNs are added
                    for wwpn in wwpns[1:]:
                        commands.append(f'aliadd "{brocade_name}", "{wwpn}"')
                else:
                    commands.append(f"# WARNING: No valid members for alias {brocade_name}")
        
        return commands
    
    def generate_zone_commands(self) -> List[str]:
        """
        Generate Brocade zone commands
        
        Returns:
            List of Brocade zone commands
        """
        commands = []
        commands.append("")
        commands.append("# ============================================")
        commands.append(f"# Zone Definitions (VSAN {self.vsan_config.vsan})")
        commands.append("# ============================================")
        
        for zone_name, zone in sorted(self.vsan_config.zones.items()):
            brocade_zone_name = self.normalize_name(zone_name)
            
            # Collect zone members (can be aliases or WWPNs)
            zone_members: List[str] = []
            
            for member in zone.members:
                if member.member_type == MemberType.FCALIAS:
                    # Reference the Brocade alias name
                    alias_name = self.normalize_name(member.value)
                    zone_members.append(alias_name)
                
                elif member.member_type == MemberType.DEVICE_ALIAS:
                    # Reference the device alias converted to Brocade alias
                    alias_name = self.normalize_name(member.value)
                    zone_members.append(alias_name)
                
                elif member.member_type == MemberType.PWWN:
                    # Direct WWPN member
                    wwpn = self.format_wwpn_brocade(member.value)
                    zone_members.append(wwpn)
                
                else:
                    # Try to resolve other member types
                    resolved = self.resolve_member_to_wwpns(member)
                    zone_members.extend(resolved)
            
            if zone_members:
                # Create zone with first member
                first_member = zone_members[0]
                commands.append("")
                commands.append(f"# Zone: {zone_name}")
                commands.append(f'zonecreate "{brocade_zone_name}", "{first_member}"')
                
                # Add remaining members
                for member in zone_members[1:]:
                    commands.append(f'zoneadd "{brocade_zone_name}", "{member}"')
            else:
                commands.append("")
                commands.append(f"# WARNING: No valid members for zone {zone_name}")
        
        return commands
    
    def generate_config_commands(self) -> List[str]:
        """
        Generate Brocade config (zoneset) commands
        
        Returns:
            List of Brocade config commands
        """
        commands = []
        commands.append("")
        commands.append("# ============================================")
        commands.append(f"# Zone Configuration (Zonesets) (VSAN {self.vsan_config.vsan})")
        commands.append("# ============================================")
        
        for zoneset_name, zoneset in sorted(self.vsan_config.zonesets.items()):
            brocade_cfg_name = self.normalize_name(zoneset_name)
            
            # Convert zone names
            zone_members = [self.normalize_name(z) for z in zoneset.members]
            
            if zone_members:
                commands.append("")
                commands.append(f"# Config: {zoneset_name}" + 
                              (" [ACTIVE]" if zoneset.is_active else ""))
                commands.append(f'cfgcreate "{brocade_cfg_name}", "{zone_members[0]}"')
                
                # Add remaining zones
                for zone in zone_members[1:]:
                    commands.append(f'cfgadd "{brocade_cfg_name}", "{zone}"')
            else:
                commands.append("")
                commands.append(f"# WARNING: No zones in zoneset {zoneset_name}")
        
        return commands
    
    def generate_activation_commands(self) -> List[str]:
        """
        Generate config enable and save commands
        
        Returns:
            List of activation commands
        """
        commands = []
        commands.append("")
        commands.append("# ============================================")
        commands.append("# Configuration Activation")
        commands.append("# ============================================")
        
        if self.vsan_config.active_zoneset:
            brocade_cfg_name = self.normalize_name(self.vsan_config.active_zoneset)
            commands.append("")
            commands.append(f"# Activate configuration (equivalent to VSAN {self.vsan_config.vsan} active zoneset)")
            commands.append(f"# WARNING: Review configuration before enabling!")
            commands.append(f'# cfgenable "{brocade_cfg_name}"')
        else:
            commands.append("")
            commands.append("# No active zoneset found in source configuration")
        
        commands.append("")
        commands.append("# Save configuration to flash")
        commands.append("# cfgsave")
        
        return commands
    
    def generate_all_commands(self) -> Tuple[List[str], List[str]]:
        """
        Generate all Brocade commands
        
        Returns:
            Tuple of (commands, warnings)
        """
        self.commands = []
        self.warnings = []
        
        # Header
        self.commands.append("#!/bin/bash")
        self.commands.append("# " + "=" * 60)
        self.commands.append("# Brocade FOS Zoning Commands")
        self.commands.append(f"# Converted from Cisco MDS VSAN {self.vsan_config.vsan}")
        self.commands.append(f"# Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        self.commands.append("# " + "=" * 60)
        self.commands.append("#")
        self.commands.append("# IMPORTANT: Review all commands before execution!")
        self.commands.append("# Some member types may require manual adjustment.")
        self.commands.append("# " + "=" * 60)
        
        # Generate command sections
        self.commands.extend(self.generate_alias_commands())
        self.commands.extend(self.generate_zone_commands())
        self.commands.extend(self.generate_config_commands())
        self.commands.extend(self.generate_activation_commands())
        
        # Add 
