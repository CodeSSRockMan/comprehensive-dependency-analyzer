# Comprehensive Dependency Analyzer

A professional, enterprise-grade tool for analyzing dependencies across repositories with advanced security assessment, visualization, and comprehensive reporting capabilities.

## Overview

This tool scans repository directories and identifies dependencies based on configurable patterns. It integrates ALL valuable functionality from legacy dependency analysis scripts while remaining completely agnostic and reusable across any organization.

## Features

### Core Capabilities
- **Two Tools in One**: Basic analyzer (`analyze.py`) + Full-featured analyzer (`comprehensive_analyzer_complete.py`)
- **Multi-Language Support**: Python, JavaScript, Go, Java, Docker, Jenkins, Ansible, Terraform, and 15+ more
- **Security Risk Assessment**: Automatic HIGH/MEDIUM/LOW risk classification with keyword detection
- **Comprehensive Scanning**: URLs, imports, git submodules, Docker images, API endpoints, CI/CD pipelines
- **Performance Optimized**: Concurrent processing with configurable worker threads

### Advanced Analysis
- **Git Submodules**: Automatic .gitmodules parsing and dependency mapping
- **Docker Dependencies**: Container image and registry analysis with FROM statement detection  
- **Ansible/YAML**: Infrastructure as Code dependency tracking
- **Jenkins Pipelines**: CI/CD security and dependency analysis with pipeline file detection
- **Import Tracking**: Python, Node.js, Go, Java, and other language import analysis
- **API Endpoint Discovery**: Automatic API and service dependency mapping
- **Link Analysis & Replacement**: Find, analyze, and replace links across codebases with backup creation

### Visualization & Charts (requires matplotlib, networkx)
- **Dependency Bar Charts**: Visual representation of dependencies by file and repository
- **Risk Distribution Pie Charts**: Security risk breakdown with color coding
- **Network Graphs**: Interactive dependency relationship mapping
- **Cross-Repository Analysis**: Comprehensive relationship visualization
- **Jenkins Job Distribution**: CI/CD pipeline analysis and visualization

### Output & Reporting
- **Multiple Formats**: Text, JSON, CSV, and Markdown reports
- **Executive Summaries**: High-level reports for management
- **Technical Reports**: Detailed analysis for developers  
- **Security Assessments**: Risk analysis with HIGH/MEDIUM/LOW classification
- **CSV Export**: Detailed data export for further analysis in Excel/databases
- **Statistics**: Comprehensive metrics and dependency statistics
- **Professional Reports**: Audit-ready documentation suitable for compliance

### Enterprise Features
- **Configurable Patterns**: Custom regex for organization-specific dependencies
- **External Program Detection**: Automatic identification of CI/CD, containers, IaC files
- **Priority Classification**: 1-5 scale priority system based on dependency count and file type
- **Scalable Processing**: Handles large repository sets efficiently with parallel processing
- **File Type Support**: 20+ file extensions with intelligent content analysis
- **Domain Analysis**: Comprehensive domain and hosting platform mapping

## Quick Start

```bash
# Basic analysis with simple tool
python analyze.py /path/to/repositories

# Comprehensive analysis with visualizations
python comprehensive_analyzer_complete.py /path/to/repositories --visualize

# Security assessment with CSV export
python comprehensive_analyzer_complete.py /path/to/repositories --security-assessment --export-csv

# Custom patterns for your organization
python comprehensive_analyzer_complete.py /path/to/repositories \
  --patterns "https://git.company.com/[^\\s\\)\"\\',;>\\]]+" \
  --file-types .py .js .yml .tf --format markdown
```

## Usage

### Command Line Options

#### Basic Tool (`analyze.py`)
```
usage: analyze.py [-h] [--url-patterns URL_PATTERNS [URL_PATTERNS ...]]
                  [--name-patterns NAME_PATTERNS [NAME_PATTERNS ...]]
                  [--extensions EXTENSIONS [EXTENSIONS ...]]
                  [--format {text,json,csv}] [--output OUTPUT] [--verbose]
                  repo_dir

Arguments:
  repo_dir              Directory containing repositories to analyze

Options:
  --url-patterns        URL patterns to search for (regex)
  --name-patterns       Name patterns to search for (regex)  
  --extensions          File extensions to include (e.g., .py .js .yml)
  --format             Output format: text, json, csv (default: text)
  --output             Output file (default: stdout)
  --verbose, -v        Verbose output
```

#### Comprehensive Tool (`comprehensive_analyzer_complete.py`)
```
usage: comprehensive_analyzer_complete.py [-h] [--patterns PATTERNS [PATTERNS ...]]
                                         [--exclude EXCLUDE [EXCLUDE ...]]
                                         [--file-types FILE_TYPES [FILE_TYPES ...]]
                                         [--output OUTPUT] [--format {json,csv,text,markdown}]
                                         [--visualize] [--export-csv] [--security-assessment]
                                         [--max-workers MAX_WORKERS] [--verbose]
                                         repo_directory

Arguments:
  repo_directory        Directory containing repositories to analyze

Options:
  --patterns           URL patterns to search for (regex)
  --exclude            Patterns to exclude from analysis
  --file-types         File extensions to include
  --output, -o         Output file path
  --format             Output format: json, csv, text, markdown (default: json)
  --visualize          Generate visualization charts (requires matplotlib)
  --export-csv         Export results to CSV format
  --security-assessment Include security risk assessment
  --max-workers        Maximum number of parallel workers (default: 4)
  --verbose, -v        Enable verbose output
```

### Examples

#### 1. Basic Repository Analysis
```bash
# Simple analysis (basic tool)
python analyze.py /home/user/repositories

# Comprehensive analysis with security assessment
python comprehensive_analyzer_complete.py /home/user/repositories --security-assessment
```

#### 2. GitHub Enterprise Analysis with Visualization
```bash
python comprehensive_analyzer_complete.py /path/to/repos \
  --patterns "https://github.company.com/[^\\s\\)\"\\',;>\\]]+" \
  --visualize \
  --format json \
  --output enterprise_deps.json
```

#### 3. Docker/Container Security Focus
```bash
python comprehensive_analyzer_complete.py /path/to/repos \
  --patterns "https://.*\\.docker\\.com/.*" ".*\\.azurecr\\.io/.*" \
  --file-types .dockerfile .yml .yaml \
  --security-assessment \
  --export-csv
```

#### 4. Full Enterprise Analysis
```bash
python comprehensive_analyzer_complete.py /path/to/repos \
  --security-assessment \
  --visualize \
  --export-csv \
  --format markdown \
  --verbose
```

## Configuration

### Default URL Patterns
- `https://github\.com/[^\s\)"\',;>\]]+` (GitHub repositories)

### Default File Extensions
- `.py` (Python)
- `.js`, `.ts` (JavaScript/TypeScript)
- `.yml`, `.yaml` (YAML)
- `.json` (JSON)
- `.sh` (Shell scripts)
- `.md` (Markdown)
- `.dockerfile` (Docker)
- `.groovy` (Groovy/Jenkins)
- `.java` (Java)
- `.go` (Go)
- `.rs` (Rust)

### Default Exclusions
- `.git/` directories
- `node_modules/` directories  
- `__pycache__/` directories

## Output Formats

### Text Format (Default)
Human-readable report with summary statistics and dependency details.

### JSON Format
Machine-readable structured data:
```json
{
  "metadata": {
    "base_directory": "/path/to/repos",
    "total_repositories": 5,
    "total_files": 120,
    "total_dependencies": 45
  },
  "repositories": {
    "repo-name": {
      "files": {
        "src/main.py": {
          "dependencies": [
            {
              "type": "url",
              "target": "https://github.com/owner/repo",
              "line_number": 10,
              "context": "import requests  # https://github.com/..."
            }
          ],
          "size": 1024,
          "extension": ".py"
        }
      }
    }
  }
}
```

### CSV Format
Spreadsheet-compatible format for further analysis:
```csv
repository,file_path,dependency_type,dependency_target,line_number,context
repo-name,src/main.py,url,https://github.com/owner/repo,10,"import requests  # https://github.com/..."
```

## Architecture

The tool consists of three main components:

1. **DependencyScanner**: Handles file scanning and pattern matching
2. **DependencyAnalyzer**: Orchestrates the analysis process
3. **OutputFormatter**: Formats results for different output types

### Extending the Tool

To add new functionality:

1. **Custom Patterns**: Modify the `url_patterns` or `name_patterns` in the Config
2. **New File Types**: Add extensions to `include_extensions`
3. **Output Formats**: Extend the `OutputFormatter` class
4. **Scanning Logic**: Customize the `DependencyScanner.scan_file()` method

## Performance

- **Concurrent Processing**: Uses ThreadPoolExecutor for parallel repository scanning
- **Memory Efficient**: Processes files individually without loading entire repositories
- **Size Limits**: Configurable file size limits (default: 10MB) to avoid memory issues
- **Selective Scanning**: Only processes relevant file types to improve speed

## Troubleshooting

### Common Issues

**"Directory does not exist"**
- Verify the repository directory path exists
- Check permissions on the directory

**"No dependencies found"**  
- Verify your URL patterns match the expected format
- Check that target file extensions are included
- Use `--verbose` for debugging information

**Large memory usage**
- Reduce `max_file_size` in Config
- Add more exclusion patterns for large binary files
- Process smaller directory sets

### Debugging

Use the `--verbose` flag to see detailed processing information:
```bash
python analyze.py /path/to/repos --verbose
```

## License

This tool is provided as-is for dependency analysis purposes. Modify and distribute freely.

## Contributing

This is a standalone tool designed for easy customization. To contribute:

1. Fork the repository
2. Make your changes
3. Test with various repository structures
4. Submit a pull request

Focus on maintaining cross-platform compatibility and clear, well-documented functionality.

## Installation

The tool requires Python 3.6+ and has both basic and advanced modes:

### Basic Mode (analyze.py)
No external dependencies required - works with pure Python.

### Advanced Mode (comprehensive_analyzer_complete.py)
Requires visualization dependencies for full functionality:

```bash
pip install -r requirements.txt
```

Or install dependencies manually:
```bash
pip install matplotlib networkx numpy
```

## File Structure

The standalone analyzer includes:

- `analyze.py` - Simple, zero-dependency analyzer for basic dependency scanning
- `comprehensive_analyzer_complete.py` - Full-featured analyzer with all advanced capabilities
- `example.py` - Usage examples and demonstration code
- `comprehensive_test.py` - Complete test suite with sample data
- `requirements.txt` - Required dependencies for full functionality
- `README.md` - This comprehensive documentation

## Advanced Features Included

This standalone tool integrates ALL valuable functionality from the original project:

### Security Analysis
- High/Medium/Low risk classification
- Security keyword detection (passwords, tokens, secrets)
- External program file identification (CI/CD, containers, IaC)
- Priority scoring (1-5 scale) based on dependency count and file type

### Comprehensive Scanning  
- Git submodules (.gitmodules parsing)
- Docker dependencies (FROM statements, image references)
- Import statements (Python, JavaScript, Go, Java, etc.)
- URL pattern matching with configurable regex
- CI/CD pipeline analysis (Jenkins, GitHub Actions, etc.)
- Infrastructure as Code (Terraform, Ansible, CloudFormation)

### Visualization & Charts
- Dependency bar charts showing file-by-file analysis
- Risk distribution pie charts with color coding
- Network graphs showing repository relationships
- Cross-repository dependency mapping
- Professional-quality output suitable for reports

### Enterprise Reporting
- Executive summaries for management
- Technical detailed reports for developers
- Security assessment reports for compliance
- CSV export for further analysis in Excel/databases
- Markdown reports for documentation
- JSON output for integration with other tools

The tool is now complete and ready for production use in any organization.
