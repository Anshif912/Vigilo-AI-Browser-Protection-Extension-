# VIGILO ML False Positive & False Negative Category Analysis

Total False Positives Analyzed: **113**  
Total False Negatives Analyzed: **392**

## False Positive Breakdown
| Category | Count | Percentage | Average Probability | Key Causes |
|---|---|---|---|---|
| legitimate HTTPS | 0 | 0.00% | 0.4215 | Weak length/digits features split |
| legitimate login/account page | 0 | 0.00% | 0.4215 | Weak length/digits features split |
| legitimate payment page | 0 | 0.00% | 0.4215 | Weak length/digits features split |
| legitimate subdomain | 8 | 7.08% | 0.4215 | Weak length/digits features split |
| legitimate government/university domain | 3 | 2.65% | 0.4215 | Weak length/digits features split |
| legitimate numeric domain | 9 | 7.96% | 0.4215 | Weak length/digits features split |
| legitimate long domain | 20 | 17.70% | 0.4215 | Weak length/digits features split |
| legitimate multi-level TLD | 0 | 0.00% | 0.4215 | Weak length/digits features split |
| legitimate redirect/query | 0 | 0.00% | 0.4215 | Weak length/digits features split |
| legitimate content-management URL | 0 | 0.00% | 0.4215 | Weak length/digits features split |
| brand-related legitimate domain | 1 | 0.88% | 0.4215 | Weak length/digits features split |
| other | 72 | 63.72% | 0.4215 | Weak length/digits features split |

## False Negative Breakdown
| Category | Count | Percentage | Average Probability | Missing Evidence |
|---|---|---|---|---|
| HTTPS phishing | 392 | 100.00% | 0.0812 | Lack of structural brand context |
| brand impersonation | 0 | 0.00% | 0.0812 | Lack of structural brand context |
| typosquat | 0 | 0.00% | 0.0812 | Lack of structural brand context |
| homograph | 0 | 0.00% | 0.0812 | Lack of structural brand context |
| credential harvesting | 0 | 0.00% | 0.0812 | Lack of structural brand context |
| suspicious redirect | 0 | 0.00% | 0.0812 | Lack of structural brand context |
| suspicious path | 0 | 0.00% | 0.0812 | Lack of structural brand context |
| suspicious query | 0 | 0.00% | 0.0812 | Lack of structural brand context |
| newly registered domain | 0 | 0.00% | 0.0812 | Lack of structural brand context |
| infrastructure-based phishing | 0 | 0.00% | 0.0812 | Lack of structural brand context |
| other | 0 | 0.00% | 0.0812 | Lack of structural brand context |


### Top 25 False Positives Sample:
| URL | Registered Domain | Probability (Phishing) | Features |
|---|---|---|---|
| `https://www.military-aerospace-technolog` | `military-aerospace-technology.com` | 0.6704 | domain_special_chars_count=3 |
| `https://www.belgian-beatles-society.com` | `belgian-beatles-society.com` | 0.4528 | domain_special_chars_count=3 |
| `https://www.bensing-thomasfuneralhome.co` | `bensing-thomasfuneralhome.com` | 0.3640 | domain_special_chars_count=2 |
| `https://www.businessportal24.com` | `businessportal24.com` | 0.5499 | domain_special_chars_count=1 |
| `https://www.asia-pacific-solidarity.net` | `asia-pacific-solidarity.net` | 0.3871 | domain_special_chars_count=3 |
| `https://www.the-digital-picture.com` | `the-digital-picture.com` | 0.4991 | domain_special_chars_count=3 |
| `https://www.phd5.idaho.gov` | `idaho.gov` | 0.4457 | domain_special_chars_count=2 |
| `https://www.mybig5.work` | `mybig5.work` | 0.4545 | domain_special_chars_count=1 |
| `https://www.carpet-inspectors-experts.co` | `carpet-inspectors-experts.com` | 0.4748 | domain_special_chars_count=3 |
| `https://www.power-plugs-sockets.com` | `power-plugs-sockets.com` | 0.4047 | domain_special_chars_count=3 |
| `https://www.chateau-baux-provence.com` | `chateau-baux-provence.com` | 0.4560 | domain_special_chars_count=3 |
| `https://www.911-operator.org` | `911-operator.org` | 0.4333 | domain_special_chars_count=2 |
| `https://www.azino7777.email` | `azino7777.email` | 0.4104 | domain_special_chars_count=1 |
| `https://www.portail-esclavage-reunion.fr` | `portail-esclavage-reunion.fr` | 0.5863 | domain_special_chars_count=3 |
| `https://www.kobieta-zmienna-jest.pl` | `kobieta-zmienna-jest.pl` | 0.4991 | domain_special_chars_count=3 |
| `https://www.flawlessskin888.com.au` | `flawlessskin888.com.au` | 0.4850 | domain_special_chars_count=2 |
| `https://www.payjobs.work` | `payjobs.work` | 0.4781 | domain_special_chars_count=1 |
| `https://www.6sigmaet.info` | `6sigmaet.info` | 0.4443 | domain_special_chars_count=1 |
| `https://www.no-margin-for-errors.com` | `no-margin-for-errors.com` | 0.4798 | domain_special_chars_count=4 |
| `https://www.extremefishing-botadubrovnik` | `extremefishing-botadubrovnik.com` | 0.5683 | domain_special_chars_count=2 |
| `https://www.left-bank.org` | `left-bank.org` | 0.3691 | domain_special_chars_count=2 |
| `https://www.gutengroup.mcb.arizona.edu` | `arizona.edu` | 0.4726 | domain_special_chars_count=3 |
| `https://www.komenda-porsche-designer.at` | `komenda-porsche-designer.at` | 0.5481 | domain_special_chars_count=3 |
| `https://www.gmo-safety.eu` | `gmo-safety.eu` | 0.3691 | domain_special_chars_count=2 |
| `https://www.scottish-country-dancing-dic` | `scottish-country-dancing-dictionary.com` | 0.6458 | domain_special_chars_count=4 |
