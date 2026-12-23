from scapy.all import get_if_list

print("\nAvailable Network Interfaces")
print("-" * 40)

for index, interface in enumerate(get_if_list()):
    print(f"{index}. {interface}")