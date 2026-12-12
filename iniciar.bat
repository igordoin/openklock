@echo off
rem Sobe o OpenKlock com Docker e abre o navegador.
cd /d "%~dp0"
where docker >nul 2>nul
if errorlevel 1 (
  echo Docker nao encontrado. Instale o Docker Desktop: https://docs.docker.com/get-docker/
  echo Ou rode sem Docker: pip install -r requirements.txt ^&^& python -m backend
  goto erro
)
docker info >nul 2>nul
if errorlevel 1 (
  echo O Docker esta instalado, mas nao esta aberto. Abra o Docker Desktop, espere ele
  echo terminar de iniciar e rode este arquivo de novo.
  goto erro
)
if not exist workspace mkdir workspace
rem A porta pode ter sido definida no .env, que o docker compose le sozinho.
if "%OPENKLOCK_PORT%"=="" if exist .env (
  for /f "tokens=2 delims==" %%a in ('findstr /b "OPENKLOCK_PORT=" .env') do set OPENKLOCK_PORT=%%a
)
if "%OPENKLOCK_PORT%"=="" set OPENKLOCK_PORT=8000
rem Usa a imagem pronta. Se ela nao puder ser baixada, ou com OPENKLOCK_BUILD=1, constroi.
if "%OPENKLOCK_BUILD%"=="1" goto construir
docker compose pull --quiet >nul 2>nul
if errorlevel 1 goto construir
echo Imagem pronta baixada. Subindo o OpenKlock.
docker compose up -d
if errorlevel 1 goto falha_subir
goto aguardar
:construir
echo Construindo o OpenKlock a partir do codigo. Na primeira vez leva alguns minutos.
docker compose up -d --build
if errorlevel 1 goto falha_subir
:aguardar
echo Aguardando o OpenKlock responder.
set /a tentativas=0
:espera
curl -fsS http://localhost:%OPENKLOCK_PORT%/api/health >nul 2>nul
if not errorlevel 1 goto pronto
set /a tentativas+=1
if %tentativas% geq 90 goto falhou
timeout /t 1 /nobreak >nul
goto espera
:pronto
echo Pronto: http://localhost:%OPENKLOCK_PORT%
start "" http://localhost:%OPENKLOCK_PORT%
exit /b 0
:falhou
echo O OpenKlock nao respondeu a tempo. Veja o que houve com: docker compose logs
goto erro
:falha_subir
echo.
echo Nao foi possivel subir o OpenKlock. Causas comuns:
echo - A porta %OPENKLOCK_PORT% ja esta em uso por outro programa. Crie um arquivo .env
echo   nesta pasta com a linha OPENKLOCK_PORT=8080 (ou outra porta livre) e rode de novo.
echo - Sem internet na primeira execucao: o Docker precisa baixar a imagem.
echo Detalhes: docker compose logs
:erro
echo.
pause
exit /b 1
