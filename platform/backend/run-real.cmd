@echo off
rem ---------------------------------------------------------------------------
rem  NileTech Cloud Security - run on this PC against the REAL AWS account.
rem
rem  Before the first run:
rem    1. Install the AWS CLI and run:  aws configure
rem       (access key of an IAM user that has deploy\iam-policy.json attached,
rem        region eu-north-1). Never use root access keys.
rem    2. pip install -r requirements.txt
rem
rem  Then double-click this file (or run it from cmd) and open
rem  http://localhost:8090 in Chrome. Keep this window open.
rem
rem  Viewing pages only reads from AWS. Buttons that act (Run drill, Rollback,
rem  Archive, Exclude, recipients, automatic response) change the real account.
rem ---------------------------------------------------------------------------
setlocal
cd /d "%~dp0"

rem ---- Values from the project design. Change them if yours differ. --------
set NT_AWS_REGION=eu-north-1
set NT_SNS_TOPIC_ARN=arn:aws:sns:eu-north-1:048364544950:security-alerts
set NT_EVENT_RULE=guardduty-high-ec2
set NT_ISOLATE_FUNCTION=isolate-instance
set NT_DLQ_NAME=isolate-instance-dlq
set NT_WAF_WEB_ACL_NAME=niletech-waf
set NT_WAF_SCOPE=CLOUDFRONT
set NT_CLOUDFRONT_DISTRIBUTION_ID=
rem Leave NT_ATHENA_DATABASE empty until the Athena tables exist (docs\athena.sql).
set NT_ATHENA_DATABASE=
set NT_ATHENA_OUTPUT=s3://niletech-central-logs-048364544950/athena-results/

rem ---- Local settings (no need to change) ----------------------------------
set NT_ENV_FILE=%~dp0local.env
set NT_DATA_DIR=%LOCALAPPDATA%\NileTech
set NT_SQLITE_PATH=%LOCALAPPDATA%\NileTech\platform.db
set NT_STATIC_DIR=%~dp0..\frontend
set NT_LISTEN_HOST=127.0.0.1
set NT_LISTEN_PORT=8090
if not exist "%NT_DATA_DIR%" mkdir "%NT_DATA_DIR%"

echo.
echo === Checking access to the AWS account ===
python -m niletech check
echo.
echo === Starting the platform on http://localhost:8090  (Ctrl+C to stop) ===
echo First run: the setup token is in %NT_DATA_DIR%\setup-token
echo.
python -m niletech serve
pause
