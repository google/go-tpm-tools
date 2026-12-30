#! /bin/bash

if [[ $EXIT_STATUS -eq 3 ]]
then
	# reboot after 2 min
	shutdown --reboot +2
fi

if [[ $EXIT_STATUS -eq 0 ]] || [[ $EXIT_STATUS -eq 1 ]] || [[ $EXIT_STATUS -eq 2 ]]
then
	# poweroff after 2 min
	shutdown --poweroff +2
fi

if [[ "${EXIT_CODE:-}" == "exited" && "${EXIT_STATUS:-}" == "4" ]]
then
	# hold VM running (debug image)
	echo "exit_script: keeping VM running (exit status 4)" > /dev/console
fi
