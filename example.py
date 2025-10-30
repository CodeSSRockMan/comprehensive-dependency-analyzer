#!/usr/bin/env python3
"""
Example usage and testing for the Dependency Analyzer
"""

import subprocess
import tempfile
import os
from pathlib import Path


def create_test_repositories():
    """Create sample test repositories for demonstration."""
    
    # Create temporary directory structure
    temp_dir = Path(tempfile.mkdtemp(prefix="dep_analyzer_test_"))
    
    # Repository 1: Python project
    repo1 = temp_dir / "python-project"
    repo1.mkdir()
    
    (repo1 / "main.py").write_text("""
import requests
# Using GitHub repository: https://github.com/psf/requests
# Docker image: https://hub.docker.com/python

def fetch_data():
    # API endpoint: https://api.github.com/users
    pass
""")
    
    (repo1 / "requirements.txt").write_text("""
requests>=2.25.0
# See: https://github.com/psf/requests/releases
""")
    
    # Repository 2: Docker project  
    repo2 = temp_dir / "docker-project"
    repo2.mkdir()
    
    (repo2 / "Dockerfile").write_text("""
FROM python:3.9
# Base image from https://hub.docker.com/_/python
RUN pip install requests
# Documentation: https://docs.docker.com/
""")
    
    (repo2 / "docker-compose.yml").write_text("""
services:
  app:
    image: my-app:latest
    # Registry: https://registry.company.com/my-app
""")
    
    # Repository 3: Configuration files
    repo3 = temp_dir / "config-project"  
    repo3.mkdir()
    
    (repo3 / "config.json").write_text("""
{
    "api_endpoint": "https://api.service.com/v1",
    "documentation": "https://docs.service.com",
    "repository": "https://github.com/company/service"
}
""")
    
    return temp_dir


def run_example_analysis():
    """Run example analysis and display results."""
    
    print("Creating test repositories...")
    test_dir = create_test_repositories()
    
    try:
        print(f"Test repositories created in: {test_dir}")
        print("\nRunning dependency analysis...\n")
        
        # Run the analyzer
        result = subprocess.run([
            "python", "analyze.py", 
            str(test_dir),
            "--verbose"
        ], capture_output=True, text=True)
        
        if result.returncode == 0:
            print("Analysis completed successfully!")
            print("\n" + "="*60)
            print("RESULTS:")
            print("="*60)
            print(result.stdout)
        else:
            print(f"Analysis failed with error: {result.stderr}")
        
        # Also test JSON output
        print("\n" + "="*60)
        print("JSON OUTPUT EXAMPLE:")
        print("="*60)
        
        json_result = subprocess.run([
            "python", "analyze.py",
            str(test_dir),
            "--format", "json"
        ], capture_output=True, text=True)
        
        if json_result.returncode == 0:
            print(json_result.stdout)
        
    finally:
        # Cleanup
        import shutil
        shutil.rmtree(test_dir)
        print(f"\nCleaned up test directory: {test_dir}")


def demonstrate_custom_patterns():
    """Demonstrate custom pattern usage."""
    
    print("\n" + "="*60)
    print("CUSTOM PATTERN EXAMPLES:")
    print("="*60)
    
    examples = [
        {
            "name": "GitHub Enterprise",
            "command": ["python", "analyze.py", "/path/to/repos", 
                       "--url-patterns", "https://github.company.com/[^\\s\\)\"\\',;>\\]]+"]
        },
        {
            "name": "Docker Registries",
            "command": ["python", "analyze.py", "/path/to/repos",
                       "--url-patterns", 
                       ".*\\.docker\\.com/.*",
                       ".*\\.azurecr\\.io/.*", 
                       "gcr\\.io/.*"]
        },
        {
            "name": "API Endpoints",
            "command": ["python", "analyze.py", "/path/to/repos",
                       "--url-patterns", "https://api\\.[^\\s\\)\"\\',;>\\]]+"]
        }
    ]
    
    for example in examples:
        print(f"\n{example['name']}:")
        print(f"Command: {' '.join(example['command'])}")


if __name__ == "__main__":
    print("Dependency Analyzer - Example Usage")
    print("="*50)
    
    # Check if analyze.py exists
    if not Path("analyze.py").exists():
        print("Error: analyze.py not found in current directory")
        print("Please run this script from the dependency_analyzer_standalone directory")
        exit(1)
    
    try:
        run_example_analysis()
        demonstrate_custom_patterns()
        
        print("\n" + "="*60)
        print("NEXT STEPS:")
        print("="*60)
        print("1. Run: python analyze.py /path/to/your/repositories")
        print("2. Try different output formats: --format json")
        print("3. Customize patterns for your environment")
        print("4. Use --verbose for debugging")
        
    except KeyboardInterrupt:
        print("\nExample cancelled by user")
    except Exception as e:
        print(f"Error running example: {e}")
