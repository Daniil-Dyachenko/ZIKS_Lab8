import time
import os
from Crypto.PublicKey import DSA
from Crypto.Signature import DSS
from Crypto.Hash import SHA256


def simulate_dsa_brute_force(target_ciphertext: bytes, target_pub_key, attempts=35000):
    print("\n" + "-" * 60)
    print(f"Спроба взламу(Криптоаналіз) алгоритму DSA:")
    print(f"Апріорна інформація: перехоплений шифротекст та відкритий ключ завантажено з файлів.")
    print(f"Мета: Підробка цифрового підпису шляхом перебору.")
    print(f"Кількість запланованих спроб: {attempts}\n")

    hash_obj = SHA256.new(target_ciphertext)
    verifier = DSS.new(target_pub_key, 'fips-186-3')

    start_time = time.perf_counter()
    success = False

    for i in range(attempts):
        fake_signature = os.urandom(64)

        try:
            verifier.verify(hash_obj, fake_signature)
            success = True
            print(f"\nЗнайдено валідний підпис на спробі №{i}!")
            break
        except ValueError:
            pass

    end_time = time.perf_counter()
    total_time = end_time - start_time

    print(f"РЕЗУЛЬТАТИ ВЗЛАМУ")
    print(f"Виконано спроб: {attempts}")
    print(f"Витрачений час: {total_time:.6f} сек.")
    print(f"Швидкість перебору: {attempts / total_time:.2f} спроб/сек.")

    if not success:
        print("\nВзлам не вдався.")

if __name__ == "__main__":
    print("Завантаження перехоплених даних.")
    try:
        with open("intercepted_message.bin", "rb") as f:
            intercepted_ciphertext = f.read()

        with open("dsa_pub_key.pem", "rb") as f:
            victim_pub_key = DSA.import_key(f.read())

        print("Файли успішно знайдено та завантажено. Починаємо перебір.")

        simulate_dsa_brute_force(intercepted_ciphertext, victim_pub_key, attempts=35000)

    except FileNotFoundError:
        print("ПОМИЛКА: Перехоплені файли не знайдено!")