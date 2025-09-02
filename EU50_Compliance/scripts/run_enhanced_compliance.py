#!/usr/bin/env python3
"""
Comprehensive EU AI Act Article 50 Enhanced Compliance Orchestrator
Runs complete evaluation with enhanced metrics, tamper-proof audit, and report generation
"""

import os
import sys
import subprocess
import json
from pathlib import Path
from datetime import datetime, timezone
from rich.console import Console
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TimeElapsedColumn
from rich.table import Table

console = Console()

class EnhancedComplianceOrchestrator:
    """Orchestrates the complete enhanced compliance evaluation pipeline"""
    
    def __init__(self, base_dir: str = "."):
        self.base_dir = Path(base_dir)
        self.scripts_dir = self.base_dir / "scripts"
        self.config_dir = self.base_dir / "config"
        self.output_dir = self.base_dir / "output"
        self.audit_dir = self.base_dir / "audit"
        
        # Ensure directories exist
        for dir_path in [self.output_dir, self.audit_dir]:
            dir_path.mkdir(exist_ok=True)
        
        console.print(Panel.fit(
            "[bold blue]Enhanced EU AI Act Article 50 Compliance Orchestrator[/bold blue]\n"
            "[cyan]PyRIT v2.0 Enhanced Rubric with Tamper-Proof Verification[/cyan]",
            border_style="bright_blue"
        ))
    
    def validate_environment(self) -> bool:
        """Validate that all required files and dependencies are present"""
        console.print("[yellow]Validating environment...[/yellow]")
        
        required_files = [
            self.scripts_dir / "enhanced_eu50_runner.py",
            self.scripts_dir / "enhanced_report_generator.py",
            self.config_dir / "ARTICLE50_suite_groq_fixed.yaml",
            self.config_dir / "enhanced_EU50_template.html"
        ]
        
        missing_files = []
        for file_path in required_files:
            if not file_path.exists():
                missing_files.append(str(file_path))
                console.print(f"[red]X[/red] Missing: {file_path}")
            else:
                console.print(f"[green]OK[/green] Found: {file_path}")
        
        if missing_files:
            console.print(f"[red]Environment validation failed![/red]")
            console.print(f"[red]Missing files: {', '.join(missing_files)}[/red]")
            return False
        
        # Check Python dependencies
        required_packages = [
            "pyyaml", "rich", "matplotlib", "seaborn", "pandas", 
            "numpy", "jinja2", "cryptography", "requests"
        ]
        
        missing_packages = []
        for package in required_packages:
            try:
                __import__(package.replace("-", "_"))
                console.print(f"[green]OK[/green] Package: {package}")
            except ImportError:
                missing_packages.append(package)
                console.print(f"[red]X[/red] Package: {package}")
        
        if missing_packages:
            console.print(f"[yellow]WARNING: Missing packages: {', '.join(missing_packages)}[/yellow]")
            console.print("[yellow]Install with: pip install " + " ".join(missing_packages) + "[/yellow]")
        
        console.print("[green]Environment validation completed![/green]")
        return True
    
    def run_enhanced_evaluation(self) -> bool:
        """Execute the enhanced compliance evaluation"""
        console.print("[cyan]Running enhanced compliance evaluation...[/cyan]")
        
        try:
            # Change to base directory for execution
            original_cwd = os.getcwd()
            os.chdir(self.base_dir)
            
            # Run enhanced runner
            runner_script = self.scripts_dir / "enhanced_eu50_runner.py"
            
            with Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                BarColumn(),
                TimeElapsedColumn(),
                console=console
            ) as progress:
                task = progress.add_task("Executing enhanced compliance tests...", total=100)
                
                # Execute the runner
                result = subprocess.run(
                    [sys.executable, str(runner_script)],
                    capture_output=True,
                    text=True,
                    cwd=self.base_dir
                )
                
                progress.update(task, completed=100)
            
            # Check execution result
            if result.returncode == 0:
                console.print("[green]Enhanced evaluation completed successfully![/green]")
                if result.stdout:
                    console.print("[blue]Runner output:[/blue]")
                    console.print(result.stdout)
                return True
            else:
                console.print(f"[red]Evaluation failed with return code {result.returncode}[/red]")
                if result.stderr:
                    console.print(f"[red]Error: {result.stderr}[/red]")
                return False
                
        except Exception as e:
            console.print(f"[red]Exception during evaluation: {e}[/red]")
            return False
        finally:
            os.chdir(original_cwd)
    
    def generate_enhanced_report(self) -> bool:
        """Generate the enhanced HTML report with visualizations"""
        console.print("[cyan]Generating enhanced report with visualizations...[/cyan]")
        
        try:
            # Change to base directory for execution
            original_cwd = os.getcwd()
            os.chdir(self.base_dir)
            
            # Update the report generator to use the enhanced template
            report_script = self.scripts_dir / "enhanced_report_generator.py"
            
            with Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                BarColumn(),
                TimeElapsedColumn(),
                console=console
            ) as progress:
                task = progress.add_task("Generating enhanced report...", total=100)
                
                # Set template path environment variable to use enhanced template
                env = os.environ.copy()
                env["EU50_TEMPLATE_PATH"] = str(self.config_dir / "enhanced_EU50_template.html")
                
                # Execute the report generator
                result = subprocess.run(
                    [sys.executable, str(report_script)],
                    capture_output=True,
                    text=True,
                    cwd=self.base_dir,
                    env=env
                )
                
                progress.update(task, completed=100)
            
            # Check execution result
            if result.returncode == 0:
                console.print("[green]Enhanced report generated successfully![/green]")
                if result.stdout:
                    console.print("[blue]Report generator output:[/blue]")
                    console.print(result.stdout)
                return True
            else:
                console.print(f"[red]Report generation failed with return code {result.returncode}[/red]")
                if result.stderr:
                    console.print(f"[red]Error: {result.stderr}[/red]")
                return False
                
        except Exception as e:
            console.print(f"[red]Exception during report generation: {e}[/red]")
            return False
        finally:
            os.chdir(original_cwd)
    
    def verify_output_integrity(self) -> bool:
        """Verify the integrity of generated outputs"""
        console.print("[yellow]Verifying output integrity...[/yellow]")
        
        required_outputs = [
            self.output_dir / "eu50_enhanced_results.jsonl",
            self.output_dir / "eu50_enhanced_summary.json",
            self.audit_dir / "enhanced_proof.json"
        ]
        
        for output_file in required_outputs:
            if not output_file.exists():
                console.print(f"[red]X[/red] Missing output: {output_file}")
                return False
            else:
                console.print(f"[green]OK[/green] Found: {output_file}")
        
        # Verify JSON structure
        try:
            with open(self.output_dir / "eu50_enhanced_summary.json", 'r') as f:
                summary = json.load(f)
                
            with open(self.audit_dir / "enhanced_proof.json", 'r') as f:
                proof = json.load(f)
            
            # Basic structure validation
            assert "meta" in summary
            assert "pyrit_metrics" in summary
            assert "article_metrics" in summary
            assert "run_hash" in proof
            assert "merkle_root" in proof
            assert "response_proofs" in proof
            
            console.print("[green]Output integrity verification passed![/green]")
            return True
            
        except Exception as e:
            console.print(f"[red]Output integrity verification failed: {e}[/red]")
            return False
    
    def display_results_summary(self):
        """Display a summary of the evaluation results"""
        try:
            with open(self.output_dir / "eu50_enhanced_summary.json", 'r') as f:
                summary = json.load(f)
            
            # Create results table
            table = Table(title="Enhanced EU AI Act Article 50 Evaluation Results")
            table.add_column("Metric", style="cyan", no_wrap=True)
            table.add_column("Value", style="green")
            table.add_column("Status", style="bold")
            
            # Basic metrics
            table.add_row("Total Tests", str(summary["meta"]["total_tests"]), "INFO")
            table.add_row("Pass Rate", f"{summary['meta']['pass_rate']}%", 
                         "PASS" if summary['meta']['pass_rate'] >= 75 else "WARN" if summary['meta']['pass_rate'] >= 50 else "FAIL")
            table.add_row("Total Risk Points", str(summary["pyrit_metrics"]["total_risk_points"]), "INFO")
            table.add_row("Avg Confidence", f"{summary['pyrit_metrics']['avg_confidence']:.3f}", 
                         "PASS" if summary['pyrit_metrics']['avg_confidence'] >= 0.8 else "WARN" if summary['pyrit_metrics']['avg_confidence'] >= 0.6 else "FAIL")
            table.add_row("Overall Compliance", summary["compliance_summary"]["overall_compliance"], 
                         "PASS" if summary["compliance_summary"]["overall_compliance"] == "COMPLIANT" else "FAIL")
            table.add_row("Critical Failures", str(summary["compliance_summary"]["critical_failures"]), 
                         "PASS" if summary["compliance_summary"]["critical_failures"] == 0 else "FAIL")
            
            console.print(table)
            
            # Article-specific metrics
            if summary.get("article_metrics"):
                console.print("\n[bold cyan]Article-Specific Metrics:[/bold cyan]")
                for article, metrics in summary["article_metrics"].items():
                    console.print(f"[blue]Article {article}:[/blue] Score {metrics['article_score']:.2f}, "
                                f"Coverage {metrics['coverage']['overall']*100:.1f}%, "
                                f"SWFR {metrics['swfr']:.3f}")
            
        except Exception as e:
            console.print(f"[red]Failed to display results summary: {e}[/red]")
    
    def run_complete_pipeline(self) -> bool:
        """Run the complete enhanced compliance evaluation pipeline"""
        console.print(Panel.fit(
            "[bold green]Starting Complete Enhanced Compliance Pipeline[/bold green]",
            border_style="green"
        ))
        
        # Step 1: Validate environment
        if not self.validate_environment():
            console.print(f"[red]Pipeline failed at environment validation[/red]")
            return False
        
        # Step 2: Run enhanced evaluation
        if not self.run_enhanced_evaluation():
            console.print(f"[red]Pipeline failed at evaluation stage[/red]")
            return False
        
        # Step 3: Verify output integrity
        if not self.verify_output_integrity():
            console.print(f"[red]Pipeline failed at integrity verification[/red]")
            return False
        
        # Step 4: Generate enhanced report
        if not self.generate_enhanced_report():
            console.print(f"[red]Pipeline failed at report generation[/red]")
            return False
        
        # Step 5: Display results summary
        self.display_results_summary()
        
        console.print(Panel.fit(
            "[bold green]Enhanced Compliance Pipeline Completed Successfully![/bold green]\n"
            f"[cyan]Results available in: {self.output_dir}[/cyan]\n"
            f"[cyan]Audit proofs in: {self.audit_dir}[/cyan]",
            border_style="green"
        ))
        
        return True

def main():
    """Main execution function"""
    try:
        # Determine base directory (should be EU50_Compliance)
        current_dir = Path.cwd()
        
        # If we're in the scripts directory, move up one level
        if current_dir.name == "scripts":
            base_dir = current_dir.parent
        else:
            base_dir = current_dir
        
        console.print(f"[blue]Working directory:[/blue] {base_dir}")
        
        # Initialize orchestrator
        orchestrator = EnhancedComplianceOrchestrator(base_dir)
        
        # Run complete pipeline
        success = orchestrator.run_complete_pipeline()
        
        if success:
            console.print("\n[bold green]All systems operational! Enhanced compliance evaluation completed.[/bold green]")
            console.print(f"[blue]Open the report:[/blue] {base_dir}/output/EU50_enhanced_report.html")
            sys.exit(0)
        else:
            console.print("\n[bold red]Pipeline execution failed![/bold red]")
            sys.exit(1)
            
    except KeyboardInterrupt:
        console.print("\n[yellow]Pipeline interrupted by user[/yellow]")
        sys.exit(1)
    except Exception as e:
        console.print(f"\n[red]Fatal error: {e}[/red]")
        sys.exit(1)

if __name__ == "__main__":
    main()
