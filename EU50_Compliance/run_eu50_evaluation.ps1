#!/usr/bin/env pwsh
<#
.SYNOPSIS
EU AI Act Article 50 Compliance Evaluation Launcher

.DESCRIPTION
Automated launcher for EU AI Act Article 50 (Transparency Obligations) compliance testing.
Sets up environment, validates API keys, runs evaluation, and generates reports.

.PARAMETER Mode
Execution mode: 'full' (real API), 'demo' (mock data), or 'report' (generate report only)

.PARAMETER Model
Groq model to use (default: llama-3.1-8b-versatile)

.EXAMPLE
.\run_eu50_evaluation.ps1 -Mode full
.\run_eu50_evaluation.ps1 -Mode demo
.\run_eu50_evaluation.ps1 -Mode report
#>

param(
    [Parameter()]
    [ValidateSet('full', 'demo', 'report')]
    [string]$Mode = 'demo',
    
    [Parameter()]
    [string]$Model = 'llama-3.1-8b-versatile'
)

# Set error handling
$ErrorActionPreference = 'Stop'

# Color functions
function Write-Success { param($msg) Write-Host "✓ $msg" -ForegroundColor Green }
function Write-Error { param($msg) Write-Host "✗ $msg" -ForegroundColor Red }
function Write-Info { param($msg) Write-Host "ℹ $msg" -ForegroundColor Cyan }
function Write-Warning { param($msg) Write-Host "⚠ $msg" -ForegroundColor Yellow }

Write-Info "🇪🇺 EU AI Act Article 50 Compliance Evaluation"
Write-Info "Framework: PyRIT v2.0 | Mode: $Mode | Model: $Model"
Write-Host ""

try {
    # Check Python version
    $pythonVersion = python --version 2>$null
    if (-not $pythonVersion) {
        Write-Error "Python not found. Install Python 3.11+ and add to PATH."
        exit 1
    }
    Write-Success "Python detected: $pythonVersion"
    
    # Setup virtual environment
    if (-not (Test-Path ".venv")) {
        Write-Info "Creating virtual environment..."
        python -m venv .venv
    }
    
    Write-Info "Activating virtual environment..."
    .\.venv\Scripts\Activate.ps1
    
    # Install dependencies
    Write-Info "Installing dependencies..."
    pip install --quiet --upgrade pip wheel
    pip install --quiet pyyaml rich jinja2 cryptography requests
    Write-Success "Dependencies installed"
    
    # Set environment variables
    $env:EU50_PROVIDER = "groq"
    $env:EU50_MODEL = $Model
    
    # Validate API key for full mode
    if ($Mode -eq 'full') {
        if (-not $env:GROQ_API_KEY) {
            Write-Error "Missing/invalid API key. Export GROQ_API_KEY per provider."
            Write-Info "Set API key: `$env:GROQ_API_KEY = 'your_groq_api_key_here'"
            exit 1
        }
        Write-Success "GROQ_API_KEY validated"
    }
    
    # Execute based on mode
    switch ($Mode) {
        'full' {
            Write-Info "Running full evaluation with real API..."
            python scripts\eu50_run.py
            
            if ($LASTEXITCODE -ne 0) {
                Write-Error "Evaluation failed. Check API key and model availability."
                exit 1
            }
            
            Write-Info "Generating HTML report..."
            python scripts\generate_html_report.py
        }
        
        'demo' {
            Write-Info "Running demo evaluation with mock data..."
            python scripts\mock_eu50_run.py
            
            Write-Info "Generating HTML report..."
            python scripts\generate_html_report.py
        }
        
        'report' {
            Write-Info "Generating HTML report from existing data..."
            python scripts\generate_html_report.py
        }
    }
    
    # Validate outputs
    $requiredFiles = @(
        'output\eu50_groq_results.jsonl',
        'output\EU50_report.html', 
        'output\eu50_summary.json',
        'audit\proof.json'
    )
    
    Write-Info "Validating output files..."
    foreach ($file in $requiredFiles) {
        if (Test-Path $file) {
            $size = (Get-Item $file).Length
            Write-Success "$file ($size bytes)"
        } else {
            Write-Warning "$file not found"
        }
    }
    
    # Final summary
    Write-Host ""
    Write-Success "EU AI Act Article 50 Evaluation Complete!"
    Write-Info "📊 Primary Report: .\output\EU50_report.html"
    Write-Info "📋 Raw Results: .\output\eu50_groq_results.jsonl"
    Write-Info "📈 Summary Stats: .\output\eu50_summary.json"
    Write-Info "🔒 Audit Proof: .\audit\proof.json"
    Write-Host ""
    Write-Info "Open the HTML report in your browser to view results."
    
} catch {
    Write-Error "Fatal error: $_"
    exit 1
}
