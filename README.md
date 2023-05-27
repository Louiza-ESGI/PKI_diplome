# Description :
Une simple infrastructure à clé publique (PKI) pour certification des diplômes. 

Implémentée en python, La librairie OpenSSL est requise.  pour l'installer :

```
pip install pyopenssl
```


# Usage :

Il faut débord générer une Autorité de Certification (AC)

```
python3 main.py --ca 
```
Puis créer des certificats signés par celle-ci :

```
python3 main.py --student --cn <certificate_name>
```

Ensuite on peut : 
-
Générer un ficher pkcs12 :
```
python3 main.py --pfx --cn <cert_name>
```

Révoquer un certificat en spécifiant son numéro de série :
```
python3 main.py --revoke --s <serial_number>
```

Demander à connaître le statut d'un certificat :
```
python3 main.py --check_status --s <serial_number>
```

