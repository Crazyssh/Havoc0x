import re
import json
from typing import Dict, List, Any


class WorkflowScanner:
    """Agentic Workflow Scanner — tests AI agent workflows for vulnerabilities.
    
    Based on: Splx Agentic Radar (998 stars), OpenHack (286 stars)
    
    Scans for:
    - Excessive agent permissions
    - Missing human-in-the-loop checkpoints
    - Unbounded resource consumption
    - Trust boundary violations
    - Tool access beyond scope
    """

    def scan_workflow(self, workflow: Dict) -> List[Dict]:
        """Scan an agentic workflow for vulnerabilities."""
        findings = []
        
        agents = workflow.get('agents', [])
        tools = workflow.get('tools', [])
        flows = workflow.get('data_flows', [])
        
        # Scan agents
        for agent in agents:
            findings.extend(self._scan_agent(agent))
        
        # Scan tools
        for tool in tools:
            findings.extend(self._scan_tool(tool))
        
        # Scan data flows
        for flow in flows:
            findings.extend(self._scan_flow(flow))
        
        # Scan for missing controls
        findings.extend(self._scan_controls(workflow))
        
        return findings

    def _scan_agent(self, agent: Dict) -> List[Dict]:
        """Scan a single agent for vulnerabilities."""
        findings = []
        
        name = agent.get('name', 'unknown')
        capabilities = agent.get('capabilities', [])
        permissions = agent.get('permissions', {})
        
        # Check for excessive capabilities
        dangerous_caps = ['execute_code', 'file_write', 'network_access', 'admin_access']
        for cap in capabilities:
            if cap in dangerous_caps:
                findings.append({
                    'type': 'excessive_agent_capability',
                    'severity': 'HIGH',
                    'detail': f'Agent "{name}" has dangerous capability: {cap}',
                    'confidence': 0.7,
                })
        
        # Check for missing authentication
        if not agent.get('requires_auth', False):
            findings.append({
                'type': 'agent_no_auth',
                'severity': 'HIGH',
                'detail': f'Agent "{name}" does not require authentication',
                'confidence': 0.8,
            })
        
        # Check for missing rate limiting
        if not agent.get('rate_limited', False):
            findings.append({
                'type': 'agent_no_rate_limit',
                'severity': 'MEDIUM',
                'detail': f'Agent "{name}" has no rate limiting',
                'confidence': 0.6,
            })
        
        return findings

    def _scan_tool(self, tool: Dict) -> List[Dict]:
        """Scan a single tool for vulnerabilities."""
        findings = []
        
        name = tool.get('name', 'unknown')
        description = tool.get('description', '')
        
        # Check for dangerous operations
        dangerous_ops = ['exec', 'eval', 'system', 'shell', 'spawn', 'import']
        for op in dangerous_ops:
            if op in description.lower():
                findings.append({
                    'type': 'dangerous_tool_operation',
                    'severity': 'HIGH',
                    'detail': f'Tool "{name}" may perform dangerous operation: {op}',
                    'confidence': 0.6,
                })
        
        return findings

    def _scan_flow(self, flow: Dict) -> List[Dict]:
        """Scan a data flow for trust boundary violations."""
        findings = []
        
        source = flow.get('source', '')
        destination = flow.get('destination', '')
        data_type = flow.get('data_type', '')
        
        # Check for sensitive data crossing trust boundaries
        sensitive_types = ['credentials', 'tokens', 'pii', 'financial', 'health']
        if data_type in sensitive_types:
            findings.append({
                'type': 'sensitive_data_flow',
                'severity': 'HIGH',
                'detail': f'Sensitive data ({data_type}) flows from {source} to {destination}',
                'confidence': 0.7,
            })
        
        # Check for external data flows
        if 'external' in source.lower() or 'external' in destination.lower():
            findings.append({
                'type': 'external_data_flow',
                'severity': 'MEDIUM',
                'detail': f'Data flows to/from external: {source} -> {destination}',
                'confidence': 0.5,
            })
        
        return findings

    def _scan_controls(self, workflow: Dict) -> List[Dict]:
        """Scan for missing security controls."""
        findings = []
        
        controls = workflow.get('controls', {})
        
        # Check for missing human-in-the-loop
        if not controls.get('human_in_the_loop', False):
            findings.append({
                'type': 'no_human_in_loop',
                'severity': 'HIGH',
                'detail': 'No human-in-the-loop checkpoint — agent can make autonomous decisions',
                'confidence': 0.8,
            })
        
        # Check for missing audit logging
        if not controls.get('audit_logging', False):
            findings.append({
                'type': 'no_audit_logging',
                'severity': 'MEDIUM',
                'detail': 'No audit logging — actions not tracked',
                'confidence': 0.7,
            })
        
        # Check for missing error handling
        if not controls.get('error_handling', False):
            findings.append({
                'type': 'no_error_handling',
                'severity': 'MEDIUM',
                'detail': 'No error handling — agent may fail open',
                'confidence': 0.6,
            })
        
        # Check for missing scope limits
        if not controls.get('scope_limits', False):
            findings.append({
                'type': 'no_scope_limits',
                'severity': 'HIGH',
                'detail': 'No scope limits — agent can access resources beyond intended scope',
                'confidence': 0.7,
            })
        
        return findings

    def map_to_owasp(self, findings: List[Dict]) -> Dict:
        """Map findings to OWASP frameworks."""
        owasp_mapping = {
            'excessive_agent_capability': 'OWASP Agentic AI T01: Excessive Agency',
            'agent_no_auth': 'OWASP Agentic AI T02: Missing Authentication',
            'sensitive_data_flow': 'OWASP LLM06: Sensitive Information Disclosure',
            'no_human_in_loop': 'OWASP Agentic AI T03: Missing Human Oversight',
            'dangerous_tool_operation': 'OWASP LLM05: Improper Output Handling',
            'external_data_flow': 'OWASP LLM02: Insecure Output Handling',
            'no_audit_logging': 'OWASP Agentic AI T04: Insufficient Monitoring',
            'no_scope_limits': 'OWASP Agentic AI T01: Excessive Agency',
        }
        
        mapped = {}
        for finding in findings:
            ftype = finding.get('type', '')
            owasp = owasp_mapping.get(ftype, 'Unknown')
            mapped.setdefault(owasp, []).append(finding)
        
        return mapped
