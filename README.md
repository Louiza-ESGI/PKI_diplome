# Description :
Une simple infrastructure à clé publique (PKI) pour certification des diplômes. 

Implémentée en python. La librairie OpenSSL est requise. 

# Usage :

Il faut débord générer une Autorité de Certification (AC)

```
python main.py --ca 
```
Puis créer des certificats signés par celle-ci :

```
python main.py --student --cn <certificate_name>
```

Ensuite on peut : 
-
Générer un ficher pkcs12 :
```
python main.py --pfx --cn <cert_name>
```

Révoquer un certificat en spécifiant son numéro de série :
```
python main.py --revoke --s <serial_number>
```

Demander à connaître le statut d'un certificat :
```
python main.py --check_status --s <serial_number>
```

