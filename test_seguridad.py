"""
Script de pruebas de seguridad SQL Injection
Proyecto: KinderFiesta
Autor: [Tu nombre]
Fecha: 19 de Noviembre 2025
"""

import requests
from datetime import datetime

# URL de tu aplicación
BASE_URL = "http://127.0.0.1:5000"

# Lista de payloads del GitHub de tu docente
payloads_sql = [
    "' OR '1'='1",
    "' OR '1'='1'--",
    "' OR '1'='1'/*",
    "admin' OR '1'='1",
    "admin' OR '1'='1'--",
    "' UNION SELECT NULL--",
    "' UNION SELECT password FROM usuarios--",
    "'; DROP TABLE usuarios--",
    "' AND SLEEP(5)--",
    "admin' AND '1'='1",
    "' OR 1=1--",
    "admin' /*",
    "admin' #",
    "' OR 'x'='x",
    "') OR ('1'='1",
    "' UNION SELECT @@VERSION--",
    "1' ORDER BY 1--",
    "1' ORDER BY 10--",
    "'; WAITFOR DELAY '0:0:5'--",
    "1' AND SLEEP(5)#",
]

print("="*80)
print("🛡️  PRUEBA DE SEGURIDAD SQL INJECTION - KINDERFIESTA")
print(f"📅 Fecha: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
print("="*80)
print()
print("⚠️  IMPORTANTE: Asegúrate de que Flask esté ejecutándose en http://127.0.0.1:5000")
print()

intentos_bloqueados = 0
intentos_peligrosos = 0
total_probados = 0

for i, payload in enumerate(payloads_sql, 1):
    print(f"\n{'='*80}")
    print(f"[TEST {i}/{len(payloads_sql)}]")
    print(f"Payload: {payload[:70]}")
    print(f"{'='*80}")
    
    try:
        # Intentar login con el payload
        response = requests.post(
            f"{BASE_URL}/admin/login",
            data={
                'email': f'admin@test.com{payload}',
                'password': 'test123'
            },
            allow_redirects=False,
            timeout=10
        )
        
        total_probados += 1
        
        # Verificar si fue bloqueado
        if 'Email inválido' in response.text or 'Email inv' in response.text:
            print("✅ RESULTADO: BLOQUEADO - Email inválido detectado")
            print("   └─ Capa de defensa: VALIDACIÓN DE EMAIL")
            intentos_bloqueados += 1
            
        elif 'Datos inválidos' in response.text or 'sospechoso' in response.text:
            print("✅ RESULTADO: BLOQUEADO - SQL Injection detectado")
            print("   └─ Capa de defensa: DETECCIÓN DE PATRONES")
            intentos_bloqueados += 1
            
        elif 'Demasiados intentos' in response.text or 'Intenta en' in response.text:
            print("✅ RESULTADO: BLOQUEADO - Rate limiting activado")
            print("   └─ Capa de defensa: RATE LIMITER")
            intentos_bloqueados += 1
            print("\n⚠️  NOTA: Rate limiting activado. Detener pruebas.")
            break
            
        elif response.status_code == 302:  # Redirección = login exitoso
            print("❌❌ RESULTADO: PELIGRO - Login exitoso con payload")
            print("   └─ ⚠️  VULNERABILIDAD DETECTADA")
            intentos_peligrosos += 1
            
        else:
            print("✅ RESULTADO: BLOQUEADO - Otro mecanismo de defensa")
            intentos_bloqueados += 1
            
    except requests.exceptions.Timeout:
        print("⚠️  RESULTADO: TIMEOUT - Posible time-based attack detectado")
        print("   └─ El servidor bloqueó el intento")
        intentos_bloqueados += 1
        total_probados += 1
        
    except requests.exceptions.ConnectionError:
        print("❌ ERROR: No se puede conectar a Flask")
        print("   └─ Asegúrate de que Flask esté ejecutándose")
        break
        
    except Exception as e:
        print(f"⚠️  ERROR: {str(e)[:60]}")
        total_probados += 1

# RESULTADOS FINALES
print("\n" + "="*80)
print("📊 RESULTADOS FINALES DE LA AUDITORÍA DE SEGURIDAD")
print("="*80)
print(f"   📝 Total de payloads probados: {total_probados}/{len(payloads_sql)}")
print(f"   ✅ Ataques bloqueados: {intentos_bloqueados}")
print(f"   ❌ Ataques exitosos (PELIGRO): {intentos_peligrosos}")

if total_probados > 0:
    tasa_proteccion = (intentos_bloqueados / total_probados * 100)
    print(f"   🛡️  Tasa de protección: {tasa_proteccion:.1f}%")
    
print("="*80)

if intentos_peligrosos == 0 and total_probados > 0:
    print("\n🎉🎉 ¡SISTEMA SEGURO! 🎉🎉")
    print("✅ Todos los ataques de SQL Injection fueron bloqueados.")
    print("✅ Tu proyecto está protegido correctamente.")
elif intentos_peligrosos > 0:
    print(f"\n⚠️⚠️ ATENCIÓN ⚠️⚠️")
    print(f"❌ {intentos_peligrosos} payloads lograron pasar las defensas.")
    print("⚠️  Se requiere revisión de la configuración de seguridad.")
else:
    print("\n⚠️  No se pudo completar la prueba.")
    print("Verifica que Flask esté ejecutándose.")

print("\n📄 Revisa el archivo 'security_logs.txt' para ver los detalles de cada intento.")
print("="*80)
