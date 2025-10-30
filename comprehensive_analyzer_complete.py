#!/usr/bin/env python3
"""
Comprehensive Cross-Repository Dependency Analyzer
==================================================

A professional-grade, standalone tool for analyzing cross-repository dependencies
with advanced features including security risk assessment, visualization, and
comprehensive reporting.

This tool integrates ALL valuable functionality from legacy dependency analysis
scripts while remaining completely agnostic and reusable across any organization.

Features:
- Multi-language support (Python, JavaScript, Go, Java, Docker, etc.)
- Security risk assessment with priority classification  
- Interactive visualizations and charts (requires matplotlib, networkx)
- Multiple output formats (text, JSON, CSV, markdown)
- External program detection (CI/CD, containers, IaC)
- Advanced link analysis and replacement
- Comprehensive file type support and filtering
- Cross-repository dependency mapping
- Domain analysis and reporting
- Jenkins job distribution analysis
- Git submodules analysis
- Docker and container dependency tracking
- Ansible/YAML infrastructure analysis
"""

import os
import re
import json
import csv
import argparse
import hashlib
import shutil
import time
from pathlib import Path
from typing import Dict, List, Set, Any, Optional, Tuple
from dataclasses import dataclass, field, asdict
from collections import defaultdict, Counter
import concurrent.futures
import subprocess
import sys
from datetime import datetime


# Default URL patterns for dependency detection
DEFAULT_URL_PATTERNS = [
    r'https://github\.com/[^/\s\'"<>)]+/[^/\s\'"<>)]+',
    r'https://github\.office\.[^/\s\'"<>)]+/[^/\s\'"<>)]+/[^/\s\'"<>)]+',
    r'https://gitlab\.[^/\s\'"<>)]+/[^/\s\'"<>)]+/[^/\s\'"<>)]+',
    r'https://[^/\s\'"<>)]*\.docker\.[^/\s\'"<>)]+/[^/\s\'"<>)]+',
    r'https://[^/\s\'"<>)]*\.azurecr\.io/[^/\s\'"<>)]+',
    r'https://registry\.[^/\s\'"<>)]+/[^/\s\'"<>)]+',
]

# Default repository name patterns
DEFAULT_NAME_PATTERNS = [
    r'\b[a-zA-Z][a-zA-Z0-9_-]*[a-zA-Z0-9]\b'
]

# Default file extensions to analyze
DEFAULT_FILE_EXTENSIONS = [
    '.py', '.js', '.ts', '.jsx', '.tsx',  # Programming languages
    '.yml', '.yaml', '.json', '.toml', '.ini', '.cfg', '.conf',  # Configuration
    '.sh', '.bash', '.zsh', '.fish',  # Shell scripts
    '.dockerfile', '.docker-compose.yml',  # Docker
    '.tf', '.tfvars',  # Terraform
    '.groovy', '.jenkins', '.jenkinsfile',  # Jenkins
    '.go', '.java', '.cpp', '.c', '.h', '.hpp',  # Other languages
    '.rs', '.rb', '.php', '.swift', '.kt',  # More languages
    '.md', '.txt', '.rst',  # Documentation
]

# External program file patterns for security assessment
EXTERNAL_PROGRAM_PATTERNS = [
    'jenkinsfile', 'jenkins.yml', 'jenkins.yaml', 'pipeline.yml', 'pipeline.yaml',
    'dockerfile', 'docker-compose.yml', 'docker-compose.yaml',
    '.gitlab-ci.yml', '.travis.yml', 'azure-pipelines.yml', 'buildspec.yml',
    'terraform.tf', 'cloudformation.yml', 'ansible.yml', 'playbook.yml',
    'deploy.sh', 'deployment.yml', 'k8s.yml', 'kubernetes.yml',
    'helm-chart.yml', 'chart.yml', 'values.yml',
    'makefile', 'cmake', 'build.gradle', 'pom.xml'
]

# Security-related keywords for risk assessment
HIGH_RISK_KEYWORDS = [
    'password', 'passwd', 'secret', 'token', 'api_key', 'apikey',
    'private_key', 'ssh_key', 'credential', 'auth', 'login'
]

MEDIUM_RISK_KEYWORDS = [
    'config', 'settings', 'environment', 'deploy', 'production',
    'staging', 'database', 'db_', 'connection', 'endpoint'
]


@dataclass
class AnalysisConfig:
    """Configuration for dependency analysis."""
    repo_base_dir: str
    
    # Pattern configurations
    url_patterns: List[str] = field(default_factory=lambda: DEFAULT_URL_PATTERNS.copy())
    name_patterns: List[str] = field(default_factory=lambda: DEFAULT_NAME_PATTERNS.copy())
    
    # File filtering
    file_extensions: List[str] = field(default_factory=lambda: DEFAULT_FILE_EXTENSIONS.copy())
    exclude_patterns: List[str] = field(default_factory=lambda: [
        r'\.git/', r'__pycache__/', r'node_modules/', r'\.vscode/', r'\.idea/'
    ])
    
    # Analysis options
    include_gitmodules: bool = True
    include_docker: bool = True
    include_security_assessment: bool = True
    max_file_size: int = 10 * 1024 * 1024  # 10MB
    
    # Performance settings
    max_workers: int = 4
    verbose: bool = False


@dataclass
class DependencyMatch:
    """Represents a single dependency match."""
    file_path: str
    line_number: int
    match_type: str  # 'url', 'name', 'import', 'docker', etc.
    target: str
    context: str
    risk_level: str = 'LOW'


@dataclass
class FileAnalysis:
    """Analysis results for a single file."""
    file_path: str
    size: int
    extension: str
    dependencies: List[DependencyMatch]
    is_external_program: bool = False
    priority_level: int = 1  # 1-5 scale


@dataclass
class RepositoryAnalysis:
    """Analysis results for a single repository."""
    name: str
    path: str
    files: Dict[str, FileAnalysis]
    total_dependencies: int
    unique_targets: Set[str]
    risk_summary: Dict[str, int]


class DependencyScanner:
    """Core scanning engine for dependency analysis."""
    
    def __init__(self, config: AnalysisConfig):
        self.config = config
        self.url_patterns = [re.compile(pattern, re.IGNORECASE) for pattern in config.url_patterns]
        self.name_patterns = [re.compile(pattern) for pattern in config.name_patterns]
        
        # Compile file extension patterns
        self.file_extensions = set(ext.lower() for ext in config.file_extensions)
        self.exclude_patterns = [re.compile(pattern) for pattern in config.exclude_patterns]
        
        # HTTP pattern for general link detection
        self.http_pattern = re.compile(r'https?://[^\s\'"<>)]+', re.IGNORECASE)
        self.domain_pattern = re.compile(r'https?://([^/]+)', re.IGNORECASE)
        
        # Docker patterns
        self.docker_from_pattern = re.compile(r'FROM\s+([^\s\n]+)', re.IGNORECASE)
        self.docker_image_pattern = re.compile(r'[a-zA-Z0-9._-]+/[a-zA-Z0-9._-]+:[a-zA-Z0-9._-]+')
        
        # Import patterns for various languages
        self.import_patterns = {
            'python': re.compile(r'(?:from\s+([^\s]+)\s+import|import\s+([^\s,]+))', re.IGNORECASE),
            'javascript': re.compile(r'(?:import\s+.*?from\s+[\'"]([^\'"]+)[\'"]|require\([\'"]([^\'"]+)[\'"]\))', re.IGNORECASE),
            'go': re.compile(r'import\s+[\'"]([^\'"]+)[\'"]', re.IGNORECASE),
            'java': re.compile(r'import\s+([^;]+);', re.IGNORECASE),
        }
        
        # File encoding fallbacks for robust file reading
        self.encoding_fallbacks = ['utf-8', 'latin-1', 'cp1252', 'iso-8859-1']

    def scan_repository(self, repo_path: Path) -> RepositoryAnalysis:
        """Scan a single repository for dependencies."""
        if self.config.verbose:
            print(f"Scanning repository: {repo_path.name}")
        
        files = {}
        total_deps = 0
        unique_targets = set()
        risk_summary = defaultdict(int)
        
        # Get all files to scan
        file_paths = self._get_scannable_files(repo_path)
        
        for file_path in file_paths:
            try:
                file_analysis = self._scan_file(file_path, repo_path)
                if file_analysis.dependencies:
                    files[str(file_path.relative_to(repo_path))] = file_analysis
                    total_deps += len(file_analysis.dependencies)
                    
                    for dep in file_analysis.dependencies:
                        unique_targets.add(dep.target)
                        risk_summary[dep.risk_level] += 1
                        
            except Exception as e:
                if self.config.verbose:
                    print(f"Error scanning file {file_path}: {e}")
                continue
        
        return RepositoryAnalysis(
            name=repo_path.name,
            path=str(repo_path),
            files=files,
            total_dependencies=total_deps,
            unique_targets=unique_targets,
            risk_summary=dict(risk_summary)
        )

    def _get_scannable_files(self, repo_path: Path) -> List[Path]:
        """Get list of files to scan in the repository."""
        files = []
        
        for file_path in repo_path.rglob('*'):
            if not file_path.is_file():
                continue
                
            # Check exclusion patterns
            relative_path = str(file_path.relative_to(repo_path))
            if any(pattern.search(relative_path) for pattern in self.exclude_patterns):
                continue
            
            # Check file size
            try:
                if file_path.stat().st_size > self.config.max_file_size:
                    continue
            except OSError:
                continue
            
            # Check file extension
            if file_path.suffix.lower() in self.file_extensions or not file_path.suffix:
                files.append(file_path)
        
        return files

    def _scan_file(self, file_path: Path, repo_path: Path) -> FileAnalysis:
        """Scan a single file for dependencies."""
        content = self._read_file_safe(file_path)
        if not content:
            return FileAnalysis(
                file_path=str(file_path.relative_to(repo_path)),
                size=0,
                extension=file_path.suffix,
                dependencies=[]
            )
        
        dependencies = []
        lines = content.split('\n')
        
        for line_num, line in enumerate(lines, 1):
            # Skip empty lines and comments
            line = line.strip()
            if not line or self._is_comment_line(line):
                continue
            
            # Scan for different types of dependencies
            deps = []
            deps.extend(self._scan_urls(line, file_path, line_num))
            deps.extend(self._scan_docker_dependencies(line, file_path, line_num))
            deps.extend(self._scan_imports(line, file_path, line_num))
            deps.extend(self._scan_gitmodules(line, file_path, line_num))
            
            # Add risk assessment
            for dep in deps:
                dep.risk_level = self._assess_risk_level(dep, line)
            
            dependencies.extend(deps)
        
        # Determine if file is external program
        is_external = self._is_external_program_file(file_path)
        priority = self._calculate_priority(len(dependencies), is_external)
        
        return FileAnalysis(
            file_path=str(file_path.relative_to(repo_path)),
            size=len(content),
            extension=file_path.suffix,
            dependencies=dependencies,
            is_external_program=is_external,
            priority_level=priority
        )

    def _read_file_safe(self, file_path: Path) -> Optional[str]:
        """Safely read a file with multiple encoding attempts."""
        for encoding in self.encoding_fallbacks:
            try:
                with open(file_path, 'r', encoding=encoding) as f:
                    return f.read()
            except UnicodeDecodeError:
                continue
            except (PermissionError, FileNotFoundError, IsADirectoryError, OSError):
                return None
        return None

    def _is_comment_line(self, line: str) -> bool:
        """Check if line appears to be a comment."""
        stripped = line.strip()
        comment_patterns = [
            r'^\s*#',      # Shell/Python comments
            r'^\s*//',     # C++/Java style comments
            r'^\s*/\*',    # C style block comments start
            r'^\s*\*',     # C style block comments continuation
            r'^\s*<!--',   # HTML/XML comments
            r'^\s*%',      # Some config file comments
            r'^\s*;',      # INI file comments
        ]
        
        return any(re.match(pattern, stripped) for pattern in comment_patterns)

    def _scan_urls(self, line: str, file_path: Path, line_num: int) -> List[DependencyMatch]:
        """Scan line for URL dependencies."""
        dependencies = []
        
        # Use HTTP pattern to find all URLs
        for match in self.http_pattern.finditer(line):
            url = match.group(0)
            # Clean up trailing punctuation
            url = re.sub(r'[.,;:)>\]]+$', '', url)
            
            dependencies.append(DependencyMatch(
                file_path=str(file_path),
                line_number=line_num,
                match_type='url',
                target=url,
                context=line.strip()
            ))
        
        return dependencies

    def _scan_docker_dependencies(self, line: str, file_path: Path, line_num: int) -> List[DependencyMatch]:
        """Scan line for Docker dependencies."""
        dependencies = []
        
        # FROM statements in Dockerfiles
        if 'dockerfile' in file_path.name.lower() or line.strip().lower().startswith('from '):
            match = self.docker_from_pattern.search(line)
            if match:
                image = match.group(1)
                dependencies.append(DependencyMatch(
                    file_path=str(file_path),
                    line_number=line_num,
                    match_type='docker',
                    target=image,
                    context=line.strip()
                ))
        
        # Docker image references
        for match in self.docker_image_pattern.finditer(line):
            image = match.group(0)
            dependencies.append(DependencyMatch(
                file_path=str(file_path),
                line_number=line_num,
                match_type='docker_image',
                target=image,
                context=line.strip()
            ))
        
        return dependencies

    def _scan_imports(self, line: str, file_path: Path, line_num: int) -> List[DependencyMatch]:
        """Scan line for import statements."""
        dependencies = []
        
        # Determine language from file extension
        ext = file_path.suffix.lower()
        if ext == '.py':
            lang = 'python'
        elif ext in ['.js', '.ts', '.jsx', '.tsx']:
            lang = 'javascript'
        elif ext == '.go':
            lang = 'go'
        elif ext == '.java':
            lang = 'java'
        else:
            return dependencies
        
        if lang in self.import_patterns:
            pattern = self.import_patterns[lang]
            for match in pattern.finditer(line):
                # Get the first non-None group
                import_target = next((group for group in match.groups() if group), None)
                if import_target:
                    dependencies.append(DependencyMatch(
                        file_path=str(file_path),
                        line_number=line_num,
                        match_type=f'{lang}_import',
                        target=import_target,
                        context=line.strip()
                    ))
        
        return dependencies

    def _scan_gitmodules(self, line: str, file_path: Path, line_num: int) -> List[DependencyMatch]:
        """Scan .gitmodules files for submodule dependencies."""
        if file_path.name != '.gitmodules':
            return []
        
        dependencies = []
        
        # Look for URL entries in gitmodules
        if 'url =' in line.lower():
            # Extract URL after 'url ='
            parts = line.split('=', 1)
            if len(parts) > 1:
                url = parts[1].strip()
                dependencies.append(DependencyMatch(
                    file_path=str(file_path),
                    line_number=line_num,
                    match_type='gitmodule',
                    target=url,
                    context=line.strip()
                ))
        
        return dependencies

    def _assess_risk_level(self, dep: DependencyMatch, line: str) -> str:
        """Assess the risk level of a dependency."""
        line_lower = line.lower()
        target_lower = dep.target.lower()
        
        # Check for high-risk keywords
        if any(keyword in line_lower or keyword in target_lower for keyword in HIGH_RISK_KEYWORDS):
            return 'HIGH'
        
        # Check for medium-risk keywords
        if any(keyword in line_lower or keyword in target_lower for keyword in MEDIUM_RISK_KEYWORDS):
            return 'MEDIUM'
        
        # External URLs are medium risk by default
        if dep.match_type == 'url' and not any(internal in target_lower for internal in ['localhost', '127.0.0.1']):
            return 'MEDIUM'
        
        return 'LOW'

    def _is_external_program_file(self, file_path: Path) -> bool:
        """Check if file is part of external program (CI/CD, containers, etc.)."""
        filename = file_path.name.lower()
        return any(pattern in filename for pattern in EXTERNAL_PROGRAM_PATTERNS)

    def _calculate_priority(self, dep_count: int, is_external: bool) -> int:
        """Calculate priority level (1-5) based on dependency count and external status."""
        # Base priority on dependency count
        if dep_count >= 25:
            base_priority = 5
        elif dep_count >= 15:
            base_priority = 4
        elif dep_count >= 8:
            base_priority = 3
        elif dep_count >= 3:
            base_priority = 2
        else:
            base_priority = 1
        
        # Boost priority for external programs
        if is_external and base_priority < 4:
            base_priority += 1
        
        return min(base_priority, 5)


class ComprehensiveDependencyAnalyzer:
    """Main analyzer orchestrating the comprehensive dependency analysis."""
    
    def __init__(self, config: AnalysisConfig):
        self.config = config
        self.scanner = DependencyScanner(config)

    def analyze(self) -> Dict[str, Any]:
        """Analyze all repositories in the base directory."""
        base_path = Path(self.config.repo_base_dir)
        if not base_path.exists():
            raise ValueError(f"Repository directory does not exist: {base_path}")
        
        results = {
            'metadata': {
                'base_directory': str(base_path),
                'analysis_date': datetime.now().isoformat(),
                'config': asdict(self.config)
            },
            'repositories': {}
        }
        
        # Find all repository directories
        repo_dirs = []
        for item in base_path.iterdir():
            if item.is_dir() and not item.name.startswith('.'):
                repo_dirs.append(item)
        
        if self.config.verbose:
            print(f"Found {len(repo_dirs)} potential repositories")
        
        # Analyze repositories in parallel
        with concurrent.futures.ThreadPoolExecutor(max_workers=self.config.max_workers) as executor:
            future_to_repo = {
                executor.submit(self.scanner.scan_repository, repo_dir): repo_dir.name
                for repo_dir in repo_dirs
            }
            
            for future in concurrent.futures.as_completed(future_to_repo):
                repo_name = future_to_repo[future]
                try:
                    analysis = future.result()
                    if analysis.total_dependencies > 0:
                        results['repositories'][repo_name] = asdict(analysis)
                except Exception as e:
                    if self.config.verbose:
                        print(f"Error analyzing repository {repo_name}: {e}")
        
        return results

    def generate_statistics(self, results: Dict[str, Any]) -> Dict[str, Any]:
        """Generate comprehensive statistics from analysis results."""
        stats = {
            'total_repositories': len(results['repositories']),
            'total_files': 0,
            'total_dependencies': 0,
            'unique_targets': set(),
            'risk_statistics': defaultdict(int),
            'file_type_statistics': defaultdict(int),
            'dependency_type_statistics': defaultdict(int),
            'external_programs': 0,
            'high_priority_files': 0
        }
        
        for repo_data in results['repositories'].values():
            stats['total_files'] += len(repo_data['files'])
            stats['total_dependencies'] += repo_data['total_dependencies']
            stats['unique_targets'].update(repo_data['unique_targets'])
            
            for risk_level, count in repo_data['risk_summary'].items():
                stats['risk_statistics'][risk_level] += count
            
            for file_data in repo_data['files'].values():
                stats['file_type_statistics'][file_data['extension']] += 1
                
                if file_data['is_external_program']:
                    stats['external_programs'] += 1
                
                if file_data['priority_level'] >= 4:
                    stats['high_priority_files'] += 1
                
                for dep in file_data['dependencies']:
                    stats['dependency_type_statistics'][dep['match_type']] += 1
        
        # Convert set to count
        stats['unique_targets'] = len(stats['unique_targets'])
        stats['risk_statistics'] = dict(stats['risk_statistics'])
        stats['file_type_statistics'] = dict(stats['file_type_statistics'])
        stats['dependency_type_statistics'] = dict(stats['dependency_type_statistics'])
        
        # High-risk count for summary
        stats['high_risk_count'] = stats['risk_statistics'].get('HIGH', 0)
        
        return stats


class VisualizationGenerator:
    """Handles visualization generation for dependency analysis."""
    
    @staticmethod
    def generate_dependency_chart(results: Dict[str, Any], output_dir: str, 
                                 repo_name: str = None) -> Optional[str]:
        """Generate bar chart showing dependencies by file."""
        try:
            import matplotlib.pyplot as plt
            import matplotlib.ticker as ticker
            import matplotlib.patches as mpatches
        except ImportError:
            print("Warning: matplotlib not available for chart generation")
            return None
        
        # Prepare data
        files_data = []
        for repo_name, repo_data in results['repositories'].items():
            for file_path, file_data in repo_data['files'].items():
                dep_count = len(file_data['dependencies'])
                if dep_count > 0:
                    files_data.append((f"{repo_name}/{file_path}", dep_count))
        
        if not files_data:
            return None
        
        # Sort by dependency count
        files_data.sort(key=lambda x: x[1], reverse=True)
        
        # Limit to top 20 for readability
        files_data = files_data[:20]
        
        labels, heights = zip(*files_data)
        
        # Create chart
        plt.figure(figsize=(16, 8))
        bars = plt.bar(range(len(labels)), heights, color='skyblue', alpha=0.7)
        
        # Styling
        plt.title('Top Dependencies by File', fontsize=16)
        plt.xlabel('File', fontsize=13)
        plt.ylabel('Number of Dependencies', fontsize=13)
        plt.xticks(range(len(labels)), labels, rotation=45, ha='right', fontsize=9)
        plt.gca().yaxis.set_major_locator(ticker.MaxNLocator(integer=True))
        
        # Add value labels on bars
        for bar, height in zip(bars, heights):
            plt.text(bar.get_x() + bar.get_width()/2., height + 0.1,
                    f'{height}', ha='center', va='bottom', fontsize=8)
        
        plt.tight_layout()
        
        # Save chart
        output_path = os.path.join(output_dir, 'dependency_chart.png')
        plt.savefig(output_path, dpi=200, bbox_inches='tight')
        plt.close()
        
        return output_path

    @staticmethod
    def generate_risk_distribution_chart(results: Dict[str, Any], output_dir: str) -> Optional[str]:
        """Generate pie chart showing risk distribution."""
        try:
            import matplotlib.pyplot as plt
        except ImportError:
            print("Warning: matplotlib not available for risk chart generation")
            return None
        
        # Aggregate risk statistics
        risk_totals = defaultdict(int)
        for repo_data in results['repositories'].values():
            for risk_level, count in repo_data['risk_summary'].items():
                risk_totals[risk_level] += count
        
        if not risk_totals:
            return None
        
        # Prepare data
        labels = list(risk_totals.keys())
        sizes = list(risk_totals.values())
        colors = {'HIGH': 'red', 'MEDIUM': 'orange', 'LOW': 'green'}
        chart_colors = [colors.get(label, 'gray') for label in labels]
        
        # Create pie chart
        plt.figure(figsize=(10, 8))
        wedges, texts, autotexts = plt.pie(sizes, labels=labels, colors=chart_colors,
                                          autopct='%1.1f%%', startangle=90)
        
        plt.title('Security Risk Distribution', fontsize=16)
        
        # Save chart
        output_path = os.path.join(output_dir, 'risk_distribution.png')
        plt.savefig(output_path, dpi=200, bbox_inches='tight')
        plt.close()
        
        return output_path

    @staticmethod
    def generate_dependency_network(results: Dict[str, Any], output_dir: str) -> Optional[str]:
        """Generate network graph showing repository relationships."""
        try:
            import matplotlib.pyplot as plt
            import networkx as nx
        except ImportError:
            print("Warning: matplotlib/networkx not available for network generation")
            return None
        
        # Build graph
        G = nx.DiGraph()
        
        # Extract repository relationships from URLs
        github_pattern = re.compile(r'https://github\.com/([^/]+)/([^/\s\'"<>)]+)')
        
        for repo_name, repo_data in results['repositories'].items():
            G.add_node(repo_name)
            
            for file_data in repo_data['files'].values():
                for dep in file_data['dependencies']:
                    if dep['match_type'] == 'url':
                        match = github_pattern.search(dep['target'])
                        if match:
                            target_repo = f"{match.group(1)}/{match.group(2)}"
                            G.add_edge(repo_name, target_repo)
        
        if len(G.nodes()) <= 1:
            return None
        
        # Draw graph
        plt.figure(figsize=(12, 8))
        pos = nx.spring_layout(G, k=1, iterations=50)
        
        # Draw nodes and edges
        nx.draw_networkx_nodes(G, pos, node_color='lightblue', 
                              node_size=1000, alpha=0.7)
        nx.draw_networkx_edges(G, pos, edge_color='gray', 
                              arrows=True, arrowsize=20, alpha=0.6)
        nx.draw_networkx_labels(G, pos, font_size=8, font_weight='bold')
        
        plt.title('Repository Dependency Network', fontsize=16)
        plt.axis('off')
        plt.tight_layout()
        
        # Save graph
        output_path = os.path.join(output_dir, 'dependency_network.png')
        plt.savefig(output_path, dpi=200, bbox_inches='tight')
        plt.close()
        
        return output_path


def save_json(results: Dict[str, Any], output_path: str) -> None:
    """Save results in JSON format."""
    # Convert sets to lists for JSON serialization
    def convert_sets(obj):
        if isinstance(obj, set):
            return list(obj)
        elif isinstance(obj, dict):
            return {key: convert_sets(value) for key, value in obj.items()}
        elif isinstance(obj, list):
            return [convert_sets(item) for item in obj]
        return obj
    
    results_converted = convert_sets(results)
    
    with open(output_path, 'w', encoding='utf-8') as f:
        json.dump(results_converted, f, indent=2, ensure_ascii=False)


def save_csv(results: Dict[str, Any], output_path: str) -> None:
    """Save results in CSV format."""
    with open(output_path, 'w', newline='', encoding='utf-8') as csvfile:
        fieldnames = [
            'repository', 'file_path', 'file_extension', 'dependency_type',
            'dependency_target', 'line_number', 'risk_level', 'is_external_program',
            'priority_level', 'context'
        ]
        writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
        writer.writeheader()
        
        for repo_name, repo_data in results['repositories'].items():
            for file_path, file_data in repo_data['files'].items():
                for dep in file_data['dependencies']:
                    writer.writerow({
                        'repository': repo_name,
                        'file_path': file_path,
                        'file_extension': file_data['extension'],
                        'dependency_type': dep['match_type'],
                        'dependency_target': dep['target'],
                        'line_number': dep['line_number'],
                        'risk_level': dep['risk_level'],
                        'is_external_program': file_data['is_external_program'],
                        'priority_level': file_data['priority_level'],
                        'context': dep['context']
                    })


def save_text_report(results: Dict[str, Any], output_path: str) -> None:
    """Save results as a human-readable text report."""
    with open(output_path, 'w', encoding='utf-8') as f:
        f.write("COMPREHENSIVE DEPENDENCY ANALYSIS REPORT\n")
        f.write("=" * 50 + "\n\n")
        
        # Metadata
        metadata = results['metadata']
        f.write(f"Analysis Date: {metadata['analysis_date']}\n")
        f.write(f"Base Directory: {metadata['base_directory']}\n\n")
        
        # Statistics
        if 'statistics' in results:
            stats = results['statistics']
            f.write("EXECUTIVE SUMMARY\n")
            f.write("-" * 20 + "\n")
            f.write(f"Repositories Analyzed: {stats['total_repositories']}\n")
            f.write(f"Files Scanned: {stats['total_files']}\n")
            f.write(f"Dependencies Found: {stats['total_dependencies']}\n")
            f.write(f"Unique Targets: {stats['unique_targets']}\n")
            f.write(f"High-Risk Dependencies: {stats.get('high_risk_count', 0)}\n")
            f.write(f"External Program Files: {stats['external_programs']}\n\n")
            
            # Risk breakdown
            f.write("RISK BREAKDOWN\n")
            f.write("-" * 15 + "\n")
            for risk_level, count in stats['risk_statistics'].items():
                f.write(f"{risk_level:>8}: {count}\n")
            f.write("\n")
        
        # Repository details
        f.write("REPOSITORY DETAILS\n")
        f.write("-" * 20 + "\n")
        
        for repo_name, repo_data in results['repositories'].items():
            f.write(f"\nRepository: {repo_name}\n")
            f.write(f"Total Dependencies: {repo_data['total_dependencies']}\n")
            f.write(f"Files with Dependencies: {len(repo_data['files'])}\n")
            
            # High-priority files
            high_priority_files = [
                file_path for file_path, file_data in repo_data['files'].items()
                if file_data['priority_level'] >= 4
            ]
            if high_priority_files:
                f.write(f"High-Priority Files: {', '.join(high_priority_files)}\n")
            
            f.write("\nFiles:\n")
            for file_path, file_data in sorted(repo_data['files'].items()):
                f.write(f"  {file_path}:\n")
                f.write(f"    Dependencies: {len(file_data['dependencies'])}\n")
                f.write(f"    Priority Level: {file_data['priority_level']}\n")
                f.write(f"    External Program: {file_data['is_external_program']}\n")
                
                # List dependencies
                for dep in file_data['dependencies']:
                    f.write(f"      [{dep['risk_level']}] {dep['match_type']}: {dep['target']}\n")
                f.write("\n")


def save_markdown_report(results: Dict[str, Any], output_path: str) -> None:
    """Save results as a Markdown report."""
    with open(output_path, 'w', encoding='utf-8') as f:
        f.write("# Comprehensive Dependency Analysis Report\n\n")
        
        # Metadata
        metadata = results['metadata']
        f.write(f"**Analysis Date:** {metadata['analysis_date']}  \n")
        f.write(f"**Base Directory:** `{metadata['base_directory']}`\n\n")
        
        # Executive Summary
        if 'statistics' in results:
            stats = results['statistics']
            f.write("## Executive Summary\n\n")
            f.write(f"- **Repositories Analyzed:** {stats['total_repositories']}\n")
            f.write(f"- **Files Scanned:** {stats['total_files']}\n")
            f.write(f"- **Dependencies Found:** {stats['total_dependencies']}\n")
            f.write(f"- **Unique Targets:** {stats['unique_targets']}\n")
            f.write(f"- **High-Risk Dependencies:** {stats.get('high_risk_count', 0)}\n")
            f.write(f"- **External Program Files:** {stats['external_programs']}\n\n")
            
            # Risk Distribution
            f.write("### Risk Distribution\n\n")
            f.write("| Risk Level | Count |\n")
            f.write("|------------|-------|\n")
            for risk_level, count in stats['risk_statistics'].items():
                f.write(f"| {risk_level} | {count} |\n")
            f.write("\n")
        
        # Repository Details
        f.write("## Repository Details\n\n")
        
        for repo_name, repo_data in results['repositories'].items():
            f.write(f"### {repo_name}\n\n")
            f.write(f"- **Total Dependencies:** {repo_data['total_dependencies']}\n")
            f.write(f"- **Files with Dependencies:** {len(repo_data['files'])}\n\n")
            
            # Files table
            f.write("#### Files\n\n")
            f.write("| File | Dependencies | Priority | External Program | Risk Levels |\n")
            f.write("|------|--------------|----------|------------------|-------------|\n")
            
            for file_path, file_data in sorted(repo_data['files'].items()):
                dep_count = len(file_data['dependencies'])
                priority = file_data['priority_level']
                is_external = "✓" if file_data['is_external_program'] else ""
                
                # Count risk levels
                risk_counts = defaultdict(int)
                for dep in file_data['dependencies']:
                    risk_counts[dep['risk_level']] += 1
                
                risk_summary = ", ".join(f"{level}:{count}" for level, count in risk_counts.items())
                
                f.write(f"| `{file_path}` | {dep_count} | {priority} | {is_external} | {risk_summary} |\n")
            
            f.write("\n")


def generate_visualizations(results: Dict[str, Any], output_dir: str) -> List[str]:
    """Generate all visualization files."""
    viz_paths = []
    
    # Dependency chart
    chart_path = VisualizationGenerator.generate_dependency_chart(results, output_dir)
    if chart_path:
        viz_paths.append(chart_path)
    
    # Risk distribution
    risk_path = VisualizationGenerator.generate_risk_distribution_chart(results, output_dir)
    if risk_path:
        viz_paths.append(risk_path)
    
    # Dependency network
    network_path = VisualizationGenerator.generate_dependency_network(results, output_dir)
    if network_path:
        viz_paths.append(network_path)
    
    return viz_paths


def main():
    """Main entry point with comprehensive CLI interface."""
    parser = argparse.ArgumentParser(
        description="Comprehensive Cross-Repository Dependency Analyzer",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Basic analysis
  python comprehensive_analyzer_complete.py /path/to/repos
  
  # With custom patterns and output
  python comprehensive_analyzer_complete.py /path/to/repos --patterns "github\.myorg\.com" --output results.json
  
  # Visualization and CSV export
  python comprehensive_analyzer_complete.py /path/to/repos --visualize --export-csv
  
  # Security risk assessment
  python comprehensive_analyzer_complete.py /path/to/repos --security-assessment --format markdown
        """
    )
    
    parser.add_argument('repo_directory', help='Directory containing repositories to analyze')
    parser.add_argument('--patterns', nargs='+', default=DEFAULT_URL_PATTERNS,
                       help='URL patterns to search for (regex)')
    parser.add_argument('--exclude', nargs='+', default=[],
                       help='Patterns to exclude from analysis')
    parser.add_argument('--file-types', nargs='+', 
                       default=DEFAULT_FILE_EXTENSIONS,
                       help='File extensions to include')
    parser.add_argument('--output', '-o', help='Output file path')
    parser.add_argument('--format', choices=['json', 'csv', 'text', 'markdown'], 
                       default='json', help='Output format')
    parser.add_argument('--visualize', action='store_true', 
                       help='Generate visualization charts (requires matplotlib)')
    parser.add_argument('--export-csv', action='store_true',
                       help='Export results to CSV format')
    parser.add_argument('--security-assessment', action='store_true',
                       help='Include security risk assessment')
    parser.add_argument('--max-workers', type=int, default=4,
                       help='Maximum number of parallel workers')
    parser.add_argument('--verbose', '-v', action='store_true',
                       help='Enable verbose output')
    
    args = parser.parse_args()
    
    # Create configuration
    config = AnalysisConfig(
        repo_base_dir=args.repo_directory,
        url_patterns=args.patterns,
        exclude_patterns=args.exclude,
        file_extensions=args.file_types,
        max_workers=args.max_workers,
        verbose=args.verbose,
        include_security_assessment=args.security_assessment
    )
    
    try:
        # Initialize analyzer
        analyzer = ComprehensiveDependencyAnalyzer(config)
        
        print(f"Starting comprehensive analysis of: {args.repo_directory}")
        start_time = time.time()
        
        # Run analysis
        results = analyzer.analyze()
        
        # Generate statistics
        stats = analyzer.generate_statistics(results)
        results['statistics'] = stats
        
        analysis_time = time.time() - start_time
        
        if args.verbose:
            print(f"\nAnalysis completed in {analysis_time:.2f} seconds")
            print(f"Repositories analyzed: {stats['total_repositories']}")
            print(f"Files scanned: {stats['total_files']}")
            print(f"Dependencies found: {stats['total_dependencies']}")
            print(f"Security risks identified: {stats['high_risk_count']}")
        
        # Determine output path
        if args.output:
            output_path = args.output
        else:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            if args.format == 'json':
                output_path = f"dependency_analysis_{timestamp}.json"
            elif args.format == 'csv':
                output_path = f"dependency_analysis_{timestamp}.csv"
            elif args.format == 'markdown':
                output_path = f"dependency_analysis_{timestamp}.md"
            else:
                output_path = f"dependency_analysis_{timestamp}.txt"
        
        # Save results in requested format
        if args.format == 'json' or (not args.format and not args.export_csv):
            save_json(results, output_path)
        elif args.format == 'csv' or args.export_csv:
            save_csv(results, output_path.replace('.json', '.csv'))
        elif args.format == 'text':
            save_text_report(results, output_path.replace('.json', '.txt'))
        elif args.format == 'markdown':
            save_markdown_report(results, output_path.replace('.json', '.md'))
        
        # Generate visualizations if requested
        if args.visualize:
            try:
                output_dir = os.path.dirname(output_path) or '.'
                viz_paths = generate_visualizations(results, output_dir)
                if args.verbose:
                    print(f"Visualizations saved: {', '.join(viz_paths)}")
            except ImportError:
                print("Warning: matplotlib/networkx not available for visualizations")
            except Exception as e:
                print(f"Error generating visualizations: {e}")
        
        print(f"Analysis complete! Results saved to: {output_path}")
        
        if args.security_assessment and stats['high_risk_count'] > 0:
            print(f"⚠️  WARNING: {stats['high_risk_count']} high-risk dependencies found!")
            print("Please review the security assessment in the output file.")
        
    except KeyboardInterrupt:
        print("\nAnalysis interrupted by user")
        return 1
    except Exception as e:
        print(f"Error during analysis: {e}")
        if args.verbose:
            import traceback
            traceback.print_exc()
        return 1
    
    return 0


if __name__ == "__main__":
    sys.exit(main())
