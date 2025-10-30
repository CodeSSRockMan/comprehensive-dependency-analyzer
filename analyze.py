#!/usr/bin/env python3
"""
Dependency Analyzer - Standalone Repository Dependency Analysis Tool

A clean, agnostic tool for analyzing dependencies across repositories.
Works with any repository structure and hosting platform.
"""

import os
import re
import json
import argparse
from pathlib import Path
from typing import Dict, List, Set, Any, Optional
from dataclasses import dataclass, field
from collections import defaultdict
import concurrent.futures


@dataclass
class Config:
    """Configuration for dependency analysis."""
    repo_base_dir: str
    url_patterns: List[str] = field(default_factory=lambda: [r'https://github\.com/[^\s\)"\',;>\]]+'])
    name_patterns: List[str] = field(default_factory=list)
    include_extensions: Set[str] = field(default_factory=lambda: {
        '.py', '.js', '.ts', '.yml', '.yaml', '.json', '.sh', '.md',
        '.dockerfile', '.groovy', '.java', '.go', '.rs'
    })
    exclude_patterns: List[str] = field(default_factory=lambda: [r'\.git/', r'node_modules/', r'__pycache__/'])
    max_file_size: int = 10 * 1024 * 1024  # 10MB
    output_format: str = "text"
    output_file: Optional[str] = None
    verbose: bool = False


class DependencyScanner:
    """Scans files for dependencies based on patterns."""
    
    def __init__(self, config: Config):
        self.config = config
        self.url_regex_patterns = [re.compile(pattern) for pattern in config.url_patterns]
        self.name_regex_patterns = [re.compile(pattern) for pattern in config.name_patterns]
        self.exclude_regex_patterns = [re.compile(pattern) for pattern in config.exclude_patterns]
    
    def should_scan_file(self, file_path: Path) -> bool:
        """Check if file should be scanned."""
        # Check if path matches exclude patterns
        path_str = str(file_path)
        for exclude_pattern in self.exclude_regex_patterns:
            if exclude_pattern.search(path_str):
                return False
        
        # Check file extension
        if file_path.suffix.lower() not in self.config.include_extensions and file_path.suffix != '':
            return False
        
        # Check file size
        try:
            if file_path.stat().st_size > self.config.max_file_size:
                return False
        except OSError:
            return False
        
        return True
    
    def scan_file(self, file_path: Path) -> Dict[str, Any]:
        """Scan a single file for dependencies."""
        dependencies = []
        
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                for line_num, line in enumerate(f, 1):
                    line = line.strip()
                    if not line or line.startswith('#'):
                        continue
                    
                    # Scan for URL patterns
                    for pattern in self.url_regex_patterns:
                        for match in pattern.finditer(line):
                            dependencies.append({
                                'type': 'url',
                                'target': match.group(0),
                                'line_number': line_num,
                                'context': line[:100]
                            })
                    
                    # Scan for name patterns
                    for pattern in self.name_regex_patterns:
                        for match in pattern.finditer(line):
                            dependencies.append({
                                'type': 'name',
                                'target': match.group(0),
                                'line_number': line_num,
                                'context': line[:100]
                            })
        
        except Exception as e:
            if self.config.verbose:
                print(f"Warning: Could not scan {file_path}: {e}")
            return {'dependencies': [], 'error': str(e)}
        
        return {
            'dependencies': dependencies,
            'size': file_path.stat().st_size,
            'extension': file_path.suffix
        }
    
    def scan_repository(self, repo_path: Path) -> Dict[str, Any]:
        """Scan all files in a repository."""
        if not repo_path.exists() or not repo_path.is_dir():
            return {}
        
        files_data = {}
        
        for file_path in repo_path.rglob('*'):
            if not file_path.is_file() or not self.should_scan_file(file_path):
                continue
            
            relative_path = file_path.relative_to(repo_path)
            files_data[str(relative_path)] = self.scan_file(file_path)
        
        return files_data


class DependencyAnalyzer:
    """Main analyzer orchestrating the dependency analysis."""
    
    def __init__(self, config: Config):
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
                'total_repositories': 0,
                'total_files': 0,
                'total_dependencies': 0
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
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as executor:
            future_to_repo = {
                executor.submit(self.scanner.scan_repository, repo_dir): repo_dir.name
                for repo_dir in repo_dirs
            }
            
            for future in concurrent.futures.as_completed(future_to_repo):
                repo_name = future_to_repo[future]
                try:
                    repo_data = future.result()
                    if repo_data:  # Only include repos with files
                        results['repositories'][repo_name] = {'files': repo_data}
                        
                        # Update metadata
                        results['metadata']['total_files'] += len(repo_data)
                        for file_data in repo_data.values():
                            results['metadata']['total_dependencies'] += len(file_data.get('dependencies', []))
                        
                        if self.config.verbose:
                            print(f"Analyzed repository: {repo_name} ({len(repo_data)} files)")
                
                except Exception as e:
                    if self.config.verbose:
                        print(f"Error analyzing {repo_name}: {e}")
        
        results['metadata']['total_repositories'] = len(results['repositories'])
        return results


class OutputFormatter:
    """Formats analysis results for different output formats."""
    
    @staticmethod
    def format_text(results: Dict[str, Any]) -> str:
        """Format results as human-readable text."""
        lines = []
        
        # Header
        lines.append("Repository Dependency Analysis Report")
        lines.append("=" * 50)
        lines.append("")
        
        # Summary
        metadata = results.get('metadata', {})
        lines.append(f"Total Repositories: {metadata.get('total_repositories', 0)}")
        lines.append(f"Total Files Scanned: {metadata.get('total_files', 0)}")
        lines.append(f"Total Dependencies: {metadata.get('total_dependencies', 0)}")
        lines.append("")
        
        # Repository details
        for repo_name, repo_data in results.get('repositories', {}).items():
            lines.append(f"Repository: {repo_name}")
            lines.append("-" * 30)
            
            files = repo_data.get('files', {})
            if not files:
                lines.append("  No files with dependencies found")
                lines.append("")
                continue
            
            for file_path, file_data in files.items():
                dependencies = file_data.get('dependencies', [])
                if dependencies:
                    lines.append(f"  File: {file_path}")
                    lines.append(f"    Dependencies: {len(dependencies)}")
                    
                    for dep in dependencies[:5]:  # Show first 5 dependencies
                        lines.append(f"      - {dep.get('type', 'unknown')}: {dep.get('target', '')}")
                        if dep.get('line_number'):
                            lines.append(f"        Line {dep['line_number']}: {dep.get('context', '')[:60]}...")
                    
                    if len(dependencies) > 5:
                        lines.append(f"      ... and {len(dependencies) - 5} more dependencies")
                    lines.append("")
            
            lines.append("")
        
        return "\n".join(lines)
    
    @staticmethod
    def format_json(results: Dict[str, Any]) -> str:
        """Format results as JSON."""
        return json.dumps(results, indent=2, ensure_ascii=False)
    
    @staticmethod
    def format_csv(results: Dict[str, Any]) -> str:
        """Format results as CSV."""
        lines = ["repository,file_path,dependency_type,dependency_target,line_number,context"]
        
        for repo_name, repo_data in results.get('repositories', {}).items():
            for file_path, file_data in repo_data.get('files', {}).items():
                for dep in file_data.get('dependencies', []):
                    line = f'"{repo_name}","{file_path}","{dep.get("type", "")}","{dep.get("target", "")}","{dep.get("line_number", "")}","{dep.get("context", "")[:100]}"'
                    lines.append(line)
        
        return "\n".join(lines)


def create_config_from_args(args) -> Config:
    """Create configuration from command line arguments."""
    config = Config(
        repo_base_dir=args.repo_dir,
        output_format=args.format,
        output_file=args.output,
        verbose=args.verbose
    )
    
    # Add custom patterns if provided
    if args.url_patterns:
        config.url_patterns = args.url_patterns
    
    if args.name_patterns:
        config.name_patterns = args.name_patterns
    
    # Add file extensions if provided
    if args.extensions:
        config.include_extensions = set(args.extensions)
    
    return config


def main():
    """Main entry point."""
    parser = argparse.ArgumentParser(
        description="Analyze repository dependencies",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Basic analysis
  %(prog)s /path/to/repositories
  
  # Output as JSON
  %(prog)s /path/to/repositories --format json --output results.json
  
  # Custom URL patterns
  %(prog)s /path/to/repositories --url-patterns "https://github.com/*" "https://gitlab.com/*"
  
  # Specific file extensions
  %(prog)s /path/to/repositories --extensions .py .js .yml
        """
    )
    
    parser.add_argument('repo_dir', 
                       help='Directory containing repositories to analyze')
    
    parser.add_argument('--url-patterns', nargs='+',
                       help='URL patterns to search for (regex)')
    
    parser.add_argument('--name-patterns', nargs='+',
                       help='Name patterns to search for (regex)')
    
    parser.add_argument('--extensions', nargs='+',
                       help='File extensions to include (e.g., .py .js .yml)')
    
    parser.add_argument('--format', choices=['text', 'json', 'csv'],
                       default='text',
                       help='Output format (default: text)')
    
    parser.add_argument('--output', 
                       help='Output file (default: stdout)')
    
    parser.add_argument('--verbose', '-v', action='store_true',
                       help='Verbose output')
    
    args = parser.parse_args()
    
    # Validate arguments
    if not Path(args.repo_dir).exists():
        print(f"Error: Directory '{args.repo_dir}' does not exist")
        return 1
    
    try:
        # Create configuration and run analysis
        config = create_config_from_args(args)
        analyzer = DependencyAnalyzer(config)
        
        if args.verbose:
            print(f"Starting analysis of: {args.repo_dir}")
        
        results = analyzer.analyze()
        
        # Format output
        if args.format == 'json':
            output = OutputFormatter.format_json(results)
        elif args.format == 'csv':
            output = OutputFormatter.format_csv(results)
        else:
            output = OutputFormatter.format_text(results)
        
        # Write output
        if args.output:
            with open(args.output, 'w', encoding='utf-8') as f:
                f.write(output)
            print(f"Results written to: {args.output}")
        else:
            print(output)
        
        return 0
        
    except Exception as e:
        print(f"Error: {e}")
        if args.verbose:
            import traceback
            traceback.print_exc()
        return 1


if __name__ == "__main__":
    exit(main())
