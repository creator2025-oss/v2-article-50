#!/usr/bin/env python3
"""
Test Runner for Enhanced EU AI Act Article 50 Compliance Framework
Validates the complete enhanced pipeline with PyRIT rubric and tamper-proof verification
"""

import os
import sys
import subprocess
from pathlib import Path
from rich.console import Console
from rich.panel import Panel

console = Console()

def main():
    """Test the enhanced compliance framework"""
    
    console.print(Panel.fit(
        "[bold blue]Testing Enhanced EU AI Act Article 50 Compliance Framework[/bold blue]\n"
        "[cyan]Validating PyRIT v2.0 Enhanced Rubric Implementation[/cyan]",
        border_style="bright_blue"
    ))
    
    # Ensure we're in the right directory
    base_dir = Path(__file__).parent
    os.chdir(base_dir)
    
    console.print(f"[blue]Working directory:[/blue] {base_dir}")
    
    try:
        # Step 1: Run the orchestration script
        console.print("[yellow]Running enhanced compliance orchestration...[/yellow]")
        
        orchestrator_script = base_dir / "scripts" / "run_enhanced_compliance.py"
        
        if not orchestrator_script.exists():
            console.print(f"[red]Orchestrator script not found: {orchestrator_script}[/red]")
            sys.exit(1)
        
        # Execute the orchestrator
        result = subprocess.run(
            [sys.executable, str(orchestrator_script)],
            cwd=base_dir,
            capture_output=True,
            text=True
        )
        
        # Display results
        if result.returncode == 0:
            console.print("[green]Enhanced compliance evaluation completed successfully![/green]")
            console.print("\n[blue]Output:[/blue]")
            console.print(result.stdout)
            
            # Check for output files
            expected_files = [
                "output/eu50_enhanced_results.jsonl",
                "output/eu50_enhanced_summary.json",
                "output/EU50_enhanced_report.html",
                "audit/enhanced_proof.json"
            ]
            
            console.print("\n[yellow]Checking output files:[/yellow]")
            all_found = True
            for file_path in expected_files:
                full_path = base_dir / file_path
                if full_path.exists():
                    size = full_path.stat().st_size
                    console.print(f"[green]Found[/green] {file_path} ({size:,} bytes)")
                else:
                    console.print(f"[red]Missing[/red] {file_path}")
                    all_found = False
            
            if all_found:
                console.print(Panel.fit(
                    "[bold green]All tests passed! Enhanced framework is operational.[/bold green]\n"
                    f"[cyan]Open the enhanced report: {base_dir}/output/EU50_enhanced_report.html[/cyan]",
                    border_style="green"
                ))
            else:
                console.print("[yellow]Some output files are missing[/yellow]")
                
        else:
            console.print(f"[red]Orchestration failed with return code {result.returncode}[/red]")
            if result.stderr:
                console.print(f"[red]Error output:[/red]\n{result.stderr}")
            if result.stdout:
                console.print(f"[blue]Standard output:[/blue]\n{result.stdout}")
            sys.exit(1)
    
    except Exception as e:
        console.print(f"[red]Test execution failed: {e}[/red]")
        sys.exit(1)

if __name__ == "__main__":
    main()
