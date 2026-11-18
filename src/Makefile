obj-m += encdriver.o
encdriver-y := mydriver.o crypto_core.o autoenc.o

all:
	make -C /lib/modules/$(shell uname -r)/build M=$(PWD) modules

clean:
	make -C /lib/modules/$(shell uname -r)/build M=$(PWD) clean
